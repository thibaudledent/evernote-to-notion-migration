#!/usr/bin/env python3
"""
Evernote to Notion Migration Tool
=======================================
Migrates Evernote .enex exports to Notion via the official Notion API.

Usage:
    python evernote_to_notion.py --token <NOTION_TOKEN> --parent-page <PAGE_ID> /path/to/exports/
"""

import argparse
import base64
import hashlib
import hmac
import io
import json
import logging
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from xml.etree import ElementTree as ET

from lxml import etree
from notion_client import Client as NotionClient
from notion_client.errors import APIResponseError
from PIL import Image
from tqdm import tqdm

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
MAX_FILE_SIZE = 5 * 1024 * 1024          # 5 MiB (Notion free plan limit)
COMPRESSION_TARGET = 4.8 * 1024 * 1024   # Target slightly under limit
NOTION_BLOCK_LIMIT = 100                  # Max blocks per API append call
NOTION_RICH_TEXT_LIMIT = 100              # Max spans per rich_text array
NOTION_RATE_LIMIT_PAUSE = 1.0            # Seconds between API calls
MAX_RETRY = 5                             # Max retries on API rate-limit
RESUME_FILE_DEFAULT = ".migration_progress.json"

# Notion API text block character limit
NOTION_TEXT_LIMIT = 1900

# Evernote encryption constants
ENC0_HEADER = b"ENC0"
ENC0_KEY_LENGTH = 16   # 128 bits
ENC0_ITERATIONS = 50000

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("migration.log", encoding="utf-8", mode="w"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("evernote2notion")


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class Attachment:
    filename: str
    mime_type: str
    data: bytes  # raw binary
    hash_md5: str = ""
    size: int = 0

    def __post_init__(self):
        self.size = len(self.data)
        if not self.hash_md5:
            self.hash_md5 = hashlib.md5(self.data).hexdigest()


@dataclass
class EvernoteNote:
    title: str
    content_html: str  # ENEX <content> XHTML
    created: Optional[datetime] = None
    updated: Optional[datetime] = None
    tags: list = field(default_factory=list)
    notebook: str = ""
    reminder_time: Optional[datetime] = None
    source_url: str = ""
    attachments: list = field(default_factory=list)  # list[Attachment]
    note_hash: str = ""  # unique identifier for resume
    guid: str = ""  # Evernote GUID (from evernote-backup --add-guid)


@dataclass
class MigrationStats:
    notes_total: int = 0
    notes_migrated: int = 0
    notes_skipped: int = 0
    notes_failed: int = 0
    notes_too_old: int = 0
    attachments_total: int = 0
    attachments_uploaded: int = 0
    attachments_compressed: int = 0
    attachments_removed: int = 0
    encrypted_sections_decrypted: int = 0
    encrypted_sections_failed: int = 0
    internal_links_resolved: int = 0
    internal_links_unresolved: int = 0
    errors: list = field(default_factory=list)

    def report(self) -> str:
        width = 60
        lines = [
            "",
            "=" * width,
            "  MIGRATION REPORT",
            "=" * width,
            f"  Notes total:              {self.notes_total}",
            f"  Notes migrated:           {self.notes_migrated}",
            f"  Notes skipped (resumed):  {self.notes_skipped}",
            f"  Notes skipped (too old):  {self.notes_too_old}",
            f"  Notes failed:             {self.notes_failed}",
            "-" * width,
            f"  Attachments total:        {self.attachments_total}",
            f"  Attachments uploaded:      {self.attachments_uploaded}",
            f"  Attachments compressed:   {self.attachments_compressed}",
            f"  Attachments removed:      {self.attachments_removed}",
            "-" * width,
            f"  Encrypted decrypted:      {self.encrypted_sections_decrypted}",
            f"  Encrypted failed:         {self.encrypted_sections_failed}",
            "-" * width,
            f"  Links resolved:           {self.internal_links_resolved}",
            f"  Links unresolved:         {self.internal_links_unresolved}",
            "-" * width,
            f"  Errors encountered:       {len(self.errors)}",
        ]
        if self.errors:
            lines.append("")
            lines.append("  Error details:")
            for i, err in enumerate(self.errors[:50], 1):
                lines.append(f"    {i}. {err}")
            if len(self.errors) > 50:
                lines.append(f"    ... and {len(self.errors) - 50} more (see migration.log)")
        lines.append("=" * width)
        return "\n".join(lines)


# ===========================================================================
# FEATURE: Evernote Encryption Decryption (ENC0 / AES-128-CBC)
# ===========================================================================
class EvernoteDecryptor:
    """
    Decrypts Evernote <en-crypt> blocks using AES-128-CBC with PBKDF2-SHA256.

    ENC0 payload format (after base64 decoding):
      bytes 0-3:   "ENC0" magic header
      bytes 4-19:  salt (16 bytes) — for deriving the AES key
      bytes 20-35: saltHMAC (16 bytes) — for deriving the HMAC key
      bytes 36-51: IV (16 bytes) — AES initialization vector
      bytes 52..:  ciphertext + HMAC digest (last 32 bytes)

    Decryption:
      1. key = PBKDF2(passphrase, salt, 50000, 16, SHA-256)
      2. keyHMAC = PBKDF2(passphrase, saltHMAC, 50000, 16, SHA-256)
      3. Verify HMAC-SHA256(keyHMAC, salt + saltHMAC + IV + ciphertext) == digest
      4. plaintext = AES-128-CBC-decrypt(key, IV, ciphertext)
      5. Remove PKCS7 padding
    """

    _Crypto = None

    @classmethod
    def _ensure_crypto(cls):
        if cls._Crypto is None:
            try:
                from Crypto.Cipher import AES as _AES
                cls._Crypto = _AES
            except ImportError:
                log.error(
                    "pycryptodome is required for decryption. "
                    "Install it with: pip install pycryptodome"
                )
                raise SystemExit(1)
        return cls._Crypto

    def __init__(self, passphrase: str):
        self.passphrase = passphrase.encode("utf-8")
        self._AES = self._ensure_crypto()

    def decrypt_block(self, b64_payload: str) -> Optional[str]:
        """
        Decrypt a single <en-crypt> base64 payload.
        Returns the decrypted HTML string, or None on failure.
        """
        try:
            raw = base64.b64decode(b64_payload.strip())
        except Exception as e:
            log.error(f"  Failed to base64-decode en-crypt block: {e}")
            return None

        # Check ENC0 header
        if len(raw) < 52 or raw[:4] != ENC0_HEADER:
            log.warning("  en-crypt block is not ENC0 format (pre-2014 RC2?) — skipping")
            return None

        salt = raw[4:20]
        salt_hmac = raw[20:36]
        iv = raw[36:52]
        body = raw[52:]

        # The last 32 bytes of body are the HMAC-SHA256 digest
        if len(body) <= 32:
            log.error("  en-crypt block too short — no ciphertext")
            return None

        ciphertext = body[:-32]
        expected_hmac = body[-32:]

        # Derive AES key using PBKDF2-HMAC-SHA256
        key = hashlib.pbkdf2_hmac(
            "sha256", self.passphrase, salt, ENC0_ITERATIONS, ENC0_KEY_LENGTH
        )
        # Derive HMAC key using PBKDF2-HMAC-SHA256 with different salt
        key_hmac = hashlib.pbkdf2_hmac(
            "sha256", self.passphrase, salt_hmac, ENC0_ITERATIONS, ENC0_KEY_LENGTH
        )

        # Verify HMAC over (header + salt + salthmac + iv + ciphertext)
        hm = hmac.new(key_hmac, digestmod=hashlib.sha256)
        hm.update(raw[:52] + ciphertext)
        computed_hmac = hm.digest()

        if not hmac.compare_digest(computed_hmac, expected_hmac):
            log.error("  HMAC verification failed — wrong passphrase?")
            return None

        # Decrypt AES-128-CBC
        try:
            cipher = self._AES.new(key, self._AES.MODE_CBC, iv)
            padded = cipher.decrypt(ciphertext)

            # Remove PKCS7 padding
            pad_len = padded[-1]
            if 1 <= pad_len <= 16 and all(b == pad_len for b in padded[-pad_len:]):
                plaintext = padded[:-pad_len]
            else:
                plaintext = padded.rstrip(b"\x00")

            return plaintext.decode("utf-8", errors="replace")

        except Exception as e:
            log.error(f"  AES decryption failed: {e}")
            return None

    def decrypt_note_content(self, html_content: str, stats: MigrationStats) -> str:
        """
        Find all <en-crypt ...>base64</en-crypt> blocks in the note HTML
        and replace each with decrypted content wrapped in markers.
        Handles multiple encrypted sections in one note in a single pass.
        """
        pattern = re.compile(
            r'<en-crypt[^>]*>(.*?)</en-crypt>',
            re.DOTALL
        )

        def replacer(match):
            b64_payload = match.group(1)
            decrypted = self.decrypt_block(b64_payload)
            if decrypted is not None:
                stats.encrypted_sections_decrypted += 1
                log.info(f"  Decrypted encrypted section ({len(decrypted)} chars)")
                return (
                    "\n--- BEGIN_ENCRYPTED_CONTENT ---\n"
                    f"{decrypted}"
                    "\n--- END_ENCRYPTED_CONTENT ---\n"
                )
            else:
                stats.encrypted_sections_failed += 1
                return "\n[ENCRYPTED CONTENT — DECRYPTION FAILED]\n"

        return pattern.sub(replacer, html_content)


# ===========================================================================
# FEATURE: Internal Note Link Resolution (single-pass, title placeholder)
# ===========================================================================
class LinkResolver:
    """
    Replaces evernote:///view/... links with readable placeholders
    containing the target note title.

    The evernote:/// link format is:
      evernote:///view/{userId}/{shardId}/{noteGuid}/{noteGuid}

    During parsing, we build a GUID → title index from all notes.
    During content conversion, we replace each link with:
      [INTERNAL LINK → Target Note Title]
    If the GUID is unknown, we preserve it as:
      [INTERNAL LINK → unknown note (guid)]
    """

    LINK_PATTERN = re.compile(
        r'<a[^>]*href="evernote:///view/\d+/s\d+/([0-9a-f-]{36})/[0-9a-f-]{36}/?"[^>]*>(.*?)</a>',
        re.DOTALL,
    )

    # Fallback for bare URLs not wrapped in <a> tags
    BARE_LINK_PATTERN = re.compile(
        r'evernote:///view/\d+/s\d+/([0-9a-f-]{36})/[0-9a-f-]{36}/?'
    )

    def __init__(self):
        self.guid_to_title: dict[str, str] = {}

    def build_guid_index(self, notes: list[EvernoteNote]):
        """Build a map of GUID → note title from all parsed notes."""
        count = 0
        for note in notes:
            if note.guid:
                self.guid_to_title[note.guid] = note.title
                count += 1
        if count:
            log.info(f"GUID index built: {count} notes have GUIDs")
        else:
            log.warning(
                "No GUIDs found in ENEX files. Internal link resolution requires "
                "exporting with: evernote-backup export --add-guid"
            )

    def has_guids(self) -> bool:
        return len(self.guid_to_title) > 0

    def rewrite_content_links(self, html_content: str, stats: MigrationStats) -> str:
        """Replace evernote:/// links with title-based placeholders."""

        def replace_anchor(match):
            guid = match.group(1)
            if guid in self.guid_to_title:
                title = self.guid_to_title[guid]
                stats.internal_links_resolved += 1
                return f"[INTERNAL LINK → {title}]"
            else:
                stats.internal_links_unresolved += 1
                return f"[INTERNAL LINK → unknown note ({guid[:8]})]"

        def replace_bare(match):
            guid = match.group(1)
            if guid in self.guid_to_title:
                title = self.guid_to_title[guid]
                stats.internal_links_resolved += 1
                return f"[INTERNAL LINK → {title}]"
            else:
                stats.internal_links_unresolved += 1
                return f"[INTERNAL LINK → unknown note ({guid[:8]})]"

        # First replace <a href="evernote:///...">text</a> tags
        result = self.LINK_PATTERN.sub(replace_anchor, html_content)
        # Then catch any bare evernote:/// URLs not wrapped in <a>
        result = self.BARE_LINK_PATTERN.sub(replace_bare, result)
        return result


# ---------------------------------------------------------------------------
# ENEX Parser
# ---------------------------------------------------------------------------
def parse_enex_datetime(dt_str: str) -> Optional[datetime]:
    """Parse Evernote datetime format: 20231215T143022Z"""
    if not dt_str:
        return None
    try:
        dt_str = dt_str.strip()
        return datetime.strptime(dt_str, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_enex_file(filepath: str, decryptor=None, stats=None) -> list[EvernoteNote]:
    """Parse an .enex file and return a list of EvernoteNote objects.

    Uses iterparse so only one <note> element lives in memory at a time,
    keeping RAM constant regardless of file size.
    """
    notes = []
    notebook_name = Path(filepath).stem

    log.info(f"Parsing ENEX file: {filepath}")

    # huge_tree=True lifts the text-node size limit; recover=True tolerates
    # minor XML issues common in Evernote exports.
    parser = etree.XMLParser(huge_tree=True, recover=True)
    context = etree.iterparse(filepath, events=("end",), tag="note", huge_tree=True)

    for _event, note_el in context:
        title = _text(note_el, "title") or "Untitled"
        content = _text(note_el, "content") or ""
        created = parse_enex_datetime(_text(note_el, "created"))
        updated = parse_enex_datetime(_text(note_el, "updated"))

        # GUID (present if exported with evernote-backup --add-guid)
        guid = _text(note_el, "guid") or ""

        tags = [t.text for t in note_el.findall("tag") if t.text]

        attrs_el = note_el.find("note-attributes")
        reminder_time = None
        source_url = ""
        if attrs_el is not None:
            reminder_time = parse_enex_datetime(_text(attrs_el, "reminder-time"))
            source_url = _text(attrs_el, "source-url") or ""

        # Decrypt encrypted sections if passphrase provided
        if decryptor and stats and "<en-crypt" in content:
            log.info(f"  Decrypting encrypted sections in: {title}")
            content = decryptor.decrypt_note_content(content, stats)

        # Attachments (resources)
        attachments = []
        for res_el in note_el.findall("resource"):
            att = _parse_resource(res_el)
            if att:
                attachments.append(att)

        note_hash = hashlib.md5(
            f"{title}:{created}:{notebook_name}".encode()
        ).hexdigest()

        notes.append(
            EvernoteNote(
                title=title,
                content_html=content,
                created=created,
                updated=updated,
                tags=tags,
                notebook=notebook_name,
                reminder_time=reminder_time,
                source_url=source_url,
                attachments=attachments,
                note_hash=note_hash,
                guid=guid,
            )
        )

        # Free the element and its siblings from memory immediately after use.
        # Without this, iterparse still accumulates the full tree.
        note_el.clear()
        while note_el.getprevious() is not None:
            del note_el.getparent()[0]

    del context
    log.info(f"Parsed {len(notes)} notes from {filepath}")
    return notes


def _text(el, tag):
    child = el.find(tag)
    return child.text if child is not None and child.text else ""


def _parse_resource(res_el) -> Optional[Attachment]:
    """Parse a <resource> element into an Attachment."""
    data_el = res_el.find("data")
    if data_el is None or not data_el.text:
        return None

    raw_b64 = data_el.text.strip()
    try:
        data = base64.b64decode(raw_b64)
    except Exception:
        return None

    mime_el = res_el.find("mime")
    mime_type = mime_el.text if mime_el is not None and mime_el.text else "application/octet-stream"

    filename = ""
    attrs = res_el.find("resource-attributes")
    if attrs is not None:
        fn_el = attrs.find("file-name")
        if fn_el is not None and fn_el.text:
            filename = fn_el.text

    rec_el = res_el.find("recognition")
    hash_md5 = ""
    if rec_el is not None and rec_el.text:
        try:
            rec_root = etree.fromstring(rec_el.text.encode())
            hash_md5 = rec_root.get("objID", "")
        except Exception:
            pass

    if not hash_md5:
        hash_md5 = hashlib.md5(data).hexdigest()

    if not filename:
        ext = mimetypes.guess_extension(mime_type) or ".bin"
        filename = f"attachment_{hash_md5[:8]}{ext}"

    return Attachment(
        filename=filename,
        mime_type=mime_type,
        data=data,
        hash_md5=hash_md5,
    )


# ---------------------------------------------------------------------------
# Attachment Compression
# ---------------------------------------------------------------------------
class AttachmentProcessor:
    """Handles compression and size enforcement for attachments."""

    def __init__(self, stats: MigrationStats):
        self.stats = stats
        self._has_ghostscript = shutil.which("gs") is not None

    def process(self, att: Attachment) -> Optional[Attachment]:
        self.stats.attachments_total += 1

        if att.size <= MAX_FILE_SIZE:
            if att.mime_type.startswith("image/") and att.size > 1 * 1024 * 1024:
                compressed = self._compress_image(att, target=att.size)
                if compressed and compressed.size < att.size:
                    log.info(f"  Light compress {att.filename}: {att.size} → {compressed.size}")
                    self.stats.attachments_compressed += 1
                    return compressed
            return att

        log.info(f"  Attachment {att.filename} is {att.size / 1024 / 1024:.1f} MB — compressing")

        if att.mime_type.startswith("image/"):
            result = self._compress_image(att, target=COMPRESSION_TARGET)
            if result and result.size <= MAX_FILE_SIZE:
                self.stats.attachments_compressed += 1
                return result
        elif att.mime_type == "application/pdf":
            result = self._compress_pdf(att)
            if result and result.size <= MAX_FILE_SIZE:
                self.stats.attachments_compressed += 1
                return result
        else:
            result = self._compress_zip(att)
            if result and result.size <= MAX_FILE_SIZE:
                self.stats.attachments_compressed += 1
                return result

        log.warning(f"  Cannot compress {att.filename} below 5 MB — removing")
        self.stats.attachments_removed += 1
        return None

    def _compress_image(self, att: Attachment, target: float = COMPRESSION_TARGET) -> Optional[Attachment]:
        try:
            img = Image.open(io.BytesIO(att.data))
            if img.mode in ("RGBA", "P"):
                img = img.convert("RGB")

            for quality in [85, 70, 55, 40, 25, 15]:
                scale = 1.0
                if quality <= 55:
                    scale = 0.75
                if quality <= 25:
                    scale = 0.5

                resized = img
                if scale < 1.0:
                    new_size = (int(img.width * scale), int(img.height * scale))
                    resized = img.resize(new_size, Image.LANCZOS)

                buf = io.BytesIO()
                resized.save(buf, format="JPEG", quality=quality, optimize=True)
                if buf.tell() <= target:
                    data = buf.getvalue()
                    new_name = Path(att.filename).stem + ".jpg"
                    log.info(f"  Compressed image {att.filename} → {new_name} "
                             f"(q={quality}, scale={scale}, {len(data) / 1024:.0f} KB)")
                    return Attachment(filename=new_name, mime_type="image/jpeg", data=data)

            for quality in [60, 40, 20]:
                buf = io.BytesIO()
                new_size = (int(img.width * 0.5), int(img.height * 0.5))
                resized = img.resize(new_size, Image.LANCZOS)
                resized.save(buf, format="WEBP", quality=quality)
                if buf.tell() <= target:
                    data = buf.getvalue()
                    new_name = Path(att.filename).stem + ".webp"
                    log.info(f"  Compressed image → WebP {new_name} ({len(data) / 1024:.0f} KB)")
                    return Attachment(filename=new_name, mime_type="image/webp", data=data)
        except Exception as e:
            log.error(f"  Image compression failed for {att.filename}: {e}")
        return None

    def _compress_pdf(self, att: Attachment) -> Optional[Attachment]:
        if not self._has_ghostscript:
            log.warning("  Ghostscript not found — cannot compress PDF")
            return self._compress_zip(att)
        try:
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp_in:
                tmp_in.write(att.data)
                tmp_in_path = tmp_in.name

            for setting in ["/ebook", "/screen"]:
                tmp_out_path = tmp_in_path + ".compressed.pdf"
                cmd = [
                    "gs", "-sDEVICE=pdfwrite", "-dCompatibilityLevel=1.4",
                    f"-dPDFSETTINGS={setting}", "-dNOPAUSE", "-dQUIET",
                    "-dBATCH", f"-sOutputFile={tmp_out_path}", tmp_in_path,
                ]
                subprocess.run(cmd, capture_output=True, timeout=120)
                if os.path.exists(tmp_out_path):
                    size = os.path.getsize(tmp_out_path)
                    if size <= COMPRESSION_TARGET:
                        with open(tmp_out_path, "rb") as f:
                            data = f.read()
                        log.info(f"  Compressed PDF {att.filename} with {setting} "
                                 f"({att.size / 1024:.0f}K → {size / 1024:.0f}K)")
                        os.unlink(tmp_in_path)
                        os.unlink(tmp_out_path)
                        return Attachment(filename=att.filename, mime_type="application/pdf", data=data)
                    os.unlink(tmp_out_path)
            os.unlink(tmp_in_path)
        except Exception as e:
            log.error(f"  PDF compression error: {e}")
        return None

    def _compress_zip(self, att: Attachment) -> Optional[Attachment]:
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                zf.writestr(att.filename, att.data)
            data = buf.getvalue()
            if data and len(data) <= COMPRESSION_TARGET:
                new_name = att.filename + ".zip"
                log.info(f"  Zipped {att.filename} ({att.size / 1024:.0f}K → {len(data) / 1024:.0f}K)")
                return Attachment(filename=new_name, mime_type="application/zip", data=data)
        except Exception as e:
            log.error(f"  Zip compression error: {e}")
        return None


# ---------------------------------------------------------------------------
# HTML → Notion Blocks converter
# ---------------------------------------------------------------------------
class HTMLToNotionBlocks:
    """Converts Evernote XHTML content to Notion API block objects."""

    def __init__(self, attachment_map: dict[str, str] = None):
        self.attachment_map = attachment_map or {}
        self.attachment_placeholder_map: dict[str, str] = {}
        self.referenced_hashes: set[str] = set()

    def convert(self, html_content: str) -> list[dict]:
        blocks = []
        html_content = html_content.strip()
        if not html_content:
            return blocks

        try:
            root = etree.fromstring(html_content.encode("utf-8"))
        except Exception:
            try:
                wrapped = f"<div>{html_content}</div>"
                root = etree.fromstring(wrapped.encode("utf-8"))
            except Exception:
                return [self._paragraph(html_content[:NOTION_TEXT_LIMIT])]

        self._walk(root, blocks)

        if not blocks:
            text = etree.tostring(root, method="text", encoding="unicode") or ""
            if text.strip():
                blocks.append(self._paragraph(text.strip()[:NOTION_TEXT_LIMIT]))

        return blocks

    def _walk(self, el, blocks: list):
        tag = etree.QName(el.tag).localname if isinstance(el.tag, str) else ""

        if tag in ("en-note", "body", "html"):
            if el.text and el.text.strip():
                blocks.append(self._paragraph(el.text.strip()))
            for child in el:
                self._walk(child, blocks)
                # Add tail text, but NOT if child is en-todo (tail is the todo text)
                child_tag = etree.QName(child.tag).localname if isinstance(child.tag, str) else ""
                if child_tag != "en-todo" and child.tail and child.tail.strip():
                    blocks.append(self._paragraph(child.tail.strip()))
            return

        if tag in ("h1", "h2", "h3"):
            rt = self._extract_rich_text(el)
            if rt and rt[0]["text"]["content"]:
                h = f"heading_{min(int(tag[1]), 3)}"
                blocks.append({"object": "block", "type": h, h: {"rich_text": rt}})

        elif tag in ("p", "div", "span"):
            # Evernote v10 code blocks: <div style="--en-codeblock:true;...">
            style = el.get("style", "")
            if "--en-codeblock:true" in style:
                code_text = self._extract_codeblock_text(el)
                if code_text:
                    blocks.append(self._code_block(code_text))
            # Check if this element contains en-todo children (checklist)
            elif self._has_todo_children(el):
                self._extract_todos(el, blocks)
            else:
                rt = self._extract_rich_text(el)
                has_text = any(s["text"]["content"].strip() for s in rt)
                if has_text:
                    blocks.append({
                        "object": "block", "type": "paragraph",
                        "paragraph": {"rich_text": rt},
                    })
            # Also process child block-level and media elements (handles deep nesting)
            self._extract_nested_media(el, blocks)

        elif tag in ("ul", "ol"):
            is_numbered = tag == "ol"
            for li in el.findall(".//{http://www.w3.org/1999/xhtml}li") or el.findall(".//li"):
                # Check if this li contains a checklist item
                if self._has_todo_children(li):
                    self._extract_todos(li, blocks)
                else:
                    rt = self._extract_rich_text(li)
                    has_text = any(s["text"]["content"].strip() for s in rt)
                    if has_text:
                        if is_numbered:
                            blocks.append({"object": "block", "type": "numbered_list_item",
                                           "numbered_list_item": {"rich_text": rt}})
                        else:
                            blocks.append({"object": "block", "type": "bulleted_list_item",
                                           "bulleted_list_item": {"rich_text": rt}})

        elif tag == "li":
            if self._has_todo_children(el):
                self._extract_todos(el, blocks)
            else:
                rt = self._extract_rich_text(el)
                has_text = any(s["text"]["content"].strip() for s in rt)
                if has_text:
                    blocks.append({"object": "block", "type": "bulleted_list_item",
                                   "bulleted_list_item": {"rich_text": rt}})

        elif tag in ("pre", "code"):
            text = self._extract_text(el)
            if text:
                blocks.append(self._code_block(text))

        elif tag == "blockquote":
            rt = self._extract_rich_text(el)
            has_text = any(s["text"]["content"].strip() for s in rt)
            if has_text:
                blocks.append({"object": "block", "type": "quote", "quote": {"rich_text": rt}})

        elif tag == "table":
            rows = self._parse_table(el)
            if rows:
                blocks.extend(self._table_blocks(rows))

        elif tag == "hr":
            blocks.append({"object": "block", "type": "divider", "divider": {}})

        elif tag == "en-media":
            self._handle_media(el, blocks)

        elif tag == "img":
            self._handle_img(el, blocks)

        elif tag == "en-todo":
            # Handled by parent element via _has_todo_children / _extract_todos
            # This branch catches bare en-todo at root level
            checked = el.get("checked", "false") == "true"
            text = (el.tail or "").strip()
            if text:
                blocks.append(self._todo(text, checked))

        elif tag == "a":
            href = el.get("href", "")
            text = self._extract_text(el) or href
            if href and text:
                blocks.append(self._paragraph(f"{text} ({href})"))

        elif tag != "br":
            if el.text and el.text.strip():
                blocks.append(self._paragraph(el.text.strip()))
            for child in el:
                self._walk(child, blocks)
            if el.tail and el.tail.strip():
                blocks.append(self._paragraph(el.tail.strip()))

    def _extract_nested_media(self, el, blocks):
        """Recursively process en-media, img, and known block tags deeply nested in rich text tags."""
        for child in el:
            child_tag = etree.QName(child.tag).localname if isinstance(child.tag, str) else ""
            if child_tag == "en-media":
                self._handle_media(child, blocks)
            elif child_tag == "img":
                self._handle_img(child, blocks)
            elif child_tag in ("ul", "ol", "table", "h1", "h2", "h3", "pre", "blockquote"):
                self._walk(child, blocks)
            else:
                self._extract_nested_media(child, blocks)

    def _has_todo_children(self, el) -> bool:
        """Check if an element contains any <en-todo> child elements."""
        style = el.get("style", "")
        if "--en-checked:" in style:
            return True
        for child in el:
            child_tag = etree.QName(child.tag).localname if isinstance(child.tag, str) else ""
            if child_tag == "en-todo":
                return True
        return False

    def _extract_todos(self, el, blocks: list):
        """Extract an element containing an <en-todo> into a to_do block."""
        checked = False
        
        style = el.get("style", "")
        if "--en-checked:true" in style:
            checked = True
        elif "--en-checked:false" in style:
            checked = False
        else:
            for child in el:
                child_tag = etree.QName(child.tag).localname if isinstance(child.tag, str) else ""
                if child_tag == "en-todo":
                    checked = child.get("checked", "false") == "true"
                    break
                
        rt = self._extract_rich_text(el)
        has_text = any(s["text"]["content"].strip() for s in rt)
        
        if not has_text:
            rt = [{"type": "text", "text": {"content": " "}}]
            
        blocks.append({
            "object": "block", "type": "to_do",
            "to_do": {"rich_text": rt, "checked": checked}
        })

    def _extract_codeblock_text(self, el) -> str:
        """
        Extract text from an Evernote v10 code block.

        Evernote v10 uses <div style="--en-codeblock:true;..."> with inner
        <div> elements for each line. We join them with newlines to preserve
        the code structure.
        """
        lines = []
        for child in el:
            child_tag = etree.QName(child.tag).localname if isinstance(child.tag, str) else ""
            if child_tag in ("div", "p", "span"):
                line_text = self._extract_text(child)
                lines.append(line_text)

        if lines:
            return "\n".join(lines).strip()

        # Fallback: extract all text if no inner divs
        return self._extract_text(el)

    def _handle_media(self, el, blocks):
        hash_val = el.get("hash", "")
        mime_type = el.get("type", "")
        if hash_val and hash_val in self.attachment_map:
            file_upload_id = self.attachment_map[hash_val]
            block_type = "image" if mime_type.startswith("image/") else "file"
            blocks.append({
                "object": "block", "type": block_type,
                block_type: {"type": "file_upload", "file_upload": {"id": file_upload_id}},
            })
            self.referenced_hashes.add(hash_val)
        elif hash_val and hash_val in self.attachment_placeholder_map:
            blocks.append(self._paragraph(self.attachment_placeholder_map[hash_val]))
            self.referenced_hashes.add(hash_val)

    def _handle_img(self, el, blocks):
        src = el.get("src", "")
        if src and src.startswith("http"):
            blocks.append({
                "object": "block", "type": "image",
                "image": {"type": "external", "external": {"url": src}},
            })

    def _extract_text(self, el) -> str:
        """Extract plain text (used where annotations don't matter, e.g. tables)."""
        return (etree.tostring(el, method="text", encoding="unicode") or "").strip()

    # -- Inline annotation support ------------------------------------------

    # Maps HTML tags to Notion annotation keys
    _ANNOTATION_TAGS = {
        "b": "bold", "strong": "bold",
        "i": "italic", "em": "italic",
        "u": "underline",
        "s": "strikethrough", "strike": "strikethrough", "del": "strikethrough",
        "code": "code",
        "mark": "highlight",
    }

    # Evernote sometimes uses CSS styles for highlighting
    _HIGHLIGHT_COLORS = {
        "yellow": "yellow_background",
        "green": "green_background",
        "blue": "blue_background",
        "pink": "pink_background",
        "purple": "purple_background",
        "red": "red_background",
        "orange": "orange_background",
        "gray": "gray_background",
        "grey": "gray_background",
    }

    def _extract_rich_text(self, el) -> list[dict]:
        """
        Walk an element tree and produce Notion rich_text spans with annotations.
        Handles bold, italic, underline, strikethrough, code, and highlight.
        Enforces Notion limits: max 2000 chars per span, max 100 spans per array.
        """
        spans = []
        self._collect_spans(el, spans, annotations={}, link=None)
        
        # Clean up leading/trailing whitespace lines resulting from block conversions
        while spans and not spans[0]["text"]["content"].strip():
            spans.pop(0)
        if spans:
            spans[0]["text"]["content"] = spans[0]["text"]["content"].lstrip('\r\n')
            
        while spans and not spans[-1]["text"]["content"].strip():
            spans.pop()
        if spans:
            spans[-1]["text"]["content"] = spans[-1]["text"]["content"].rstrip('\r\n')

        # Filter empty spans and enforce the 2000-char limit per span
        result = []
        for span in spans:
            text = span["text"]["content"]
            if not text:
                continue
            while text:
                chunk = text[:NOTION_TEXT_LIMIT]
                text = text[NOTION_TEXT_LIMIT:]
                rt = {"type": "text", "text": {"content": chunk}}
                if "annotations" in span and span["annotations"]:
                    rt["annotations"] = dict(span["annotations"])
                if span["text"].get("link"):
                    rt["text"]["link"] = span["text"]["link"]
                result.append(rt)

        # Enforce Notion's 100-span limit per rich_text array
        if len(result) > NOTION_RICH_TEXT_LIMIT:
            # Merge trailing spans into the last allowed slot
            kept = result[:NOTION_RICH_TEXT_LIMIT - 1]
            overflow_text = "".join(
                s["text"]["content"] for s in result[NOTION_RICH_TEXT_LIMIT - 1:]
            )
            kept.append({
                "type": "text",
                "text": {"content": overflow_text[:NOTION_TEXT_LIMIT]},
            })
            result = kept

        return result or [{"type": "text", "text": {"content": ""}}]

    def _collect_spans(self, el, spans: list, annotations: dict, link: dict = None):
        """Recursively collect text spans with inherited annotations and link."""
        tag = etree.QName(el.tag).localname if isinstance(el.tag, str) else ""

        # Determine annotations introduced by this element
        new_annotations = dict(annotations)

        if tag in self._ANNOTATION_TAGS:
            key = self._ANNOTATION_TAGS[tag]
            if key == "highlight":
                new_annotations["color"] = "yellow_background"
            else:
                new_annotations[key] = True

        # Check for CSS-based highlighting via style attribute
        style = el.get("style", "")
        if style:
            bg_match = re.search(
                r'background(?:-color)?\s*:\s*([a-zA-Z]+)', style
            )
            if bg_match:
                color_name = bg_match.group(1).lower()
                notion_color = self._HIGHLIGHT_COLORS.get(color_name)
                if notion_color:
                    new_annotations["color"] = notion_color

        # Handle <a> tags — inherit link to all children
        new_link = link
        if tag == "a":
            href = el.get("href", "")
            if href:
                href = href.strip()
                # Notion strictly requires http, https, or mailto and limits length
                if len(href) <= NOTION_TEXT_LIMIT and href.startswith(("http://", "https://", "mailto:")):
                    new_link = {"url": href}

        # Add this element's direct text
        if el.text:
            span = {"type": "text", "text": {"content": el.text}}
            if new_annotations:
                span["annotations"] = dict(new_annotations)
            if new_link:
                span["text"]["link"] = new_link
            spans.append(span)

        # Recurse into children
        for child in el:
            child_tag = etree.QName(child.tag).localname if isinstance(child.tag, str) else ""
            # Skip TRUE block-level elements that we map to unique Notion blocks
            if child_tag in ("en-media", "img", "ul", "ol", "table",
                             "h1", "h2", "h3", "pre", "blockquote", "hr"):
                continue

            if child_tag == "br":
                spans.append({"type": "text", "text": {"content": "\n"}})

            is_block = child_tag in ("div", "p")
            if is_block and spans:
                last_text = spans[-1]["text"]["content"]
                if last_text and not last_text.endswith("\n"):
                    spans.append({"type": "text", "text": {"content": "\n"}})

            self._collect_spans(child, spans, new_annotations, new_link)

            if is_block and spans:
                last_text = spans[-1]["text"]["content"]
                if last_text and not last_text.endswith("\n"):
                    spans.append({"type": "text", "text": {"content": "\n"}})

            # Add tail text (text after the child's closing tag)
            if child.tail:
                tail_text = child.tail
                # If tail is pure whitespace and follows a block element, it's just XML indentation
                if is_block and tail_text.strip() == "":
                    tail_text = ""

                if tail_text:
                    span = {"type": "text", "text": {"content": tail_text}}
                    if new_annotations:
                        span["annotations"] = dict(new_annotations)
                    if new_link:
                        span["text"]["link"] = new_link
                    spans.append(span)

    # -- Rich text helpers --------------------------------------------------

    def _rich_text(self, text: str) -> list[dict]:
        """Simple plain rich_text (no annotations). Used for headings etc."""
        chunks = []
        while text:
            chunks.append({"type": "text", "text": {"content": text[:NOTION_TEXT_LIMIT]}})
            text = text[NOTION_TEXT_LIMIT:]
        return chunks or [{"type": "text", "text": {"content": ""}}]

    def _rich_paragraph(self, el) -> dict:
        """Build a paragraph block with inline annotations from an element."""
        return {
            "object": "block", "type": "paragraph",
            "paragraph": {"rich_text": self._extract_rich_text(el)},
        }

    def _paragraph(self, text):
        return {"object": "block", "type": "paragraph", "paragraph": {"rich_text": self._rich_text(text)}}

    def _heading(self, text, level):
        h = f"heading_{min(level, 3)}"
        return {"object": "block", "type": h, h: {"rich_text": self._rich_text(text)}}

    def _bulleted_list(self, text):
        return {"object": "block", "type": "bulleted_list_item", "bulleted_list_item": {"rich_text": self._rich_text(text)}}

    def _numbered_list(self, text):
        return {"object": "block", "type": "numbered_list_item", "numbered_list_item": {"rich_text": self._rich_text(text)}}

    def _todo(self, text, checked=False):
        return {"object": "block", "type": "to_do", "to_do": {"rich_text": self._rich_text(text), "checked": checked}}

    def _code_block(self, text):
        return {"object": "block", "type": "code", "code": {"rich_text": self._rich_text(text), "language": "plain text"}}

    def _quote(self, text):
        return {"object": "block", "type": "quote", "quote": {"rich_text": self._rich_text(text)}}

    def _parse_table(self, el):
        rows = []
        for tr in el.iter():
            tag = etree.QName(tr.tag).localname if isinstance(tr.tag, str) else ""
            if tag == "tr":
                cells = []
                for td in tr:
                    td_tag = etree.QName(td.tag).localname if isinstance(td.tag, str) else ""
                    if td_tag in ("td", "th"):
                        cells.append(self._extract_text(td))
                if cells:
                    rows.append(cells)
        return rows

    def _table_blocks(self, rows):
        if not rows:
            return []
        width = max(len(r) for r in rows)
        table_rows = []
        for row in rows:
            padded = row + [""] * (width - len(row))
            table_rows.append({
                "type": "table_row",
                "table_row": {"cells": [[{"type": "text", "text": {"content": c[:NOTION_TEXT_LIMIT]}}] for c in padded]},
            })
        
        blocks = []
        for i in range(0, len(table_rows), 100):
            chunk = table_rows[i:i + 100]
            blocks.append({
                "object": "block", 
                "type": "table", 
                "table": {
                    "table_width": width, 
                    "has_column_header": True if i == 0 else False,
                    "children": chunk
                }
            })
        return blocks


# ---------------------------------------------------------------------------
# Notion Uploader
# ---------------------------------------------------------------------------
class NotionUploader:
    def __init__(self, token: str, parent_page_id: str):
        self.client = NotionClient(auth=token)
        self.parent_page_id = parent_page_id
        self._notebook_db_cache: dict[str, str] = {}

    def _api_call(self, fn, *args, **kwargs):
        for attempt in range(MAX_RETRY):
            try:
                result = fn(*args, **kwargs)
                time.sleep(NOTION_RATE_LIMIT_PAUSE)
                return result
            except APIResponseError as e:
                if e.status == 429:
                    wait = min(2 ** attempt * 2, 30)
                    log.warning(f"Rate limited — waiting {wait}s (attempt {attempt + 1})")
                    time.sleep(wait)
                else:
                    raise
        raise RuntimeError(f"API call failed after {MAX_RETRY} retries")

    def get_or_create_main_db(self) -> str:
        db_key = "MAIN_DB"
        if db_key in self._notebook_db_cache:
            return self._notebook_db_cache[db_key]
        db = self._api_call(
            self.client.databases.create,
            parent={"type": "page_id", "page_id": self.parent_page_id},
            title=[{"type": "text", "text": {"content": "📒 Evernote Notes"}}],
            initial_data_source={
                "properties": {
                    "Name": {"title": {}},
                    "Tags": {"multi_select": {}},
                    "Notebook": {"select": {}},
                    "Created": {"date": {}},
                    "Updated": {"date": {}},
                    "Reminder": {"date": {}},
                    "Source URL": {"url": {}},
                },
            },
        )
        # Response includes data_sources[0].id — use that as parent for page creation.
        data_sources = db.get("data_sources", [])
        db_id = data_sources[0]["id"] if data_sources else db["id"]
        self._notebook_db_cache[db_key] = db_id
        log.info(f"Created main database (data_source_id={db_id})")
        return db_id

    # Notion bans these extensions (executable binaries)
    _BANNED_EXTENSIONS = {
        ".apk", ".app", ".com", ".ear", ".elf", ".exe",
        ".ipa", ".jar", ".js", ".xap", ".xbe", ".xex", ".xpi",
    }

    def upload_file(self, att: Attachment) -> Optional[str]:
        try:
            # Sanitize filename: add .bin suffix if extension is banned
            filename = att.filename
            ext = Path(filename).suffix.lower()
            if ext in self._BANNED_EXTENSIONS:
                filename = filename + ".bin"
                log.info(f"  Renamed {att.filename} → {filename} (banned extension)")

            # Ensure filename is not too long (Notion limit: 900 bytes)
            if len(filename.encode("utf-8")) > 890:
                stem = Path(filename).stem[:100]
                suffix = Path(filename).suffix
                filename = f"{stem}{suffix}"

            create_resp = self._api_call(
                self.client.request,
                path="file_uploads", method="POST",
                body={"mode": "single_part", "filename": filename, "content_type": att.mime_type},
                auth=self.client.options.auth,
            )
            upload_id = create_resp["id"]
            upload_url = create_resp["upload_url"]

            # Send file as multipart/form-data (required by Notion API)
            import requests as req
            resp = req.post(
                upload_url,
                headers={
                    "Authorization": f"Bearer {self.client.options.auth}",
                    "Notion-Version": self.client.options.notion_version,
                    # Do NOT set Content-Type — requests handles multipart boundary
                },
                files={"file": (filename, att.data, att.mime_type)},
                timeout=120,
            )
            resp.raise_for_status()
            log.info(f"  Uploaded {filename} ({att.size / 1024:.0f} KB) → {upload_id}")
            return upload_id
        except Exception as e:
            log.error(f"  File upload failed for {att.filename}: {e}")
            return None

    def create_note_page(self, note: EvernoteNote, stats: MigrationStats,
                         link_resolver: Optional[LinkResolver] = None) -> Optional[str]:
        db_id = self.get_or_create_main_db()

        # Process attachments
        processor = AttachmentProcessor(stats)
        attachment_map = {}
        placeholder_map = {}
        uploaded_file_ids = []

        # 1. Sequentially preprocess attachments
        to_upload = []
        for att in note.attachments:
            processed = processor.process(att)
            if processed is None:
                placeholder_map[att.hash_md5] = f"[ATTACHMENT REMOVED: {att.filename} was larger than 5MB]"
            else:
                to_upload.append((att, processed))

        # 2. Upload in parallel (network I/O bound)
        import concurrent.futures
        if to_upload:
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                # Submit upload tasks
                future_to_att = {
                    executor.submit(self.upload_file, processed): (att, processed)
                    for att, processed in to_upload
                }
                for future in concurrent.futures.as_completed(future_to_att):
                    att, processed = future_to_att[future]
                    try:
                        file_upload_id = future.result()
                        if file_upload_id:
                            attachment_map[att.hash_md5] = file_upload_id
                            uploaded_file_ids.append((file_upload_id, processed))
                            stats.attachments_uploaded += 1
                        else:
                            placeholder_map[att.hash_md5] = f"[ATTACHMENT UPLOAD FAILED: {att.filename}]"
                    except Exception as e:
                        placeholder_map[att.hash_md5] = f"[ATTACHMENT UPLOAD FAILED: {att.filename} ({e})]"

        # Resolve internal links in content
        content = note.content_html
        if link_resolver:
            content = link_resolver.rewrite_content_links(content, stats)

        # Convert to Notion blocks
        converter = HTMLToNotionBlocks(attachment_map)
        converter.attachment_placeholder_map = placeholder_map
        blocks = converter.convert(content)

        # Add reminder callout
        if note.reminder_time:
            blocks.insert(0, {
                "object": "block", "type": "callout",
                "callout": {
                    "rich_text": [{"type": "text", "text": {"content": f"Reminder: {note.reminder_time.strftime('%Y-%m-%d %H:%M')}"}}],
                    "icon": {"type": "emoji", "emoji": "⏰"},
                },
            })

        # Append non-inline attachments
        referenced_hashes = converter.referenced_hashes
        for file_id, att in uploaded_file_ids:
            if att.hash_md5 not in referenced_hashes:
                block_type = "image" if att.mime_type.startswith("image/") else "file"
                blocks.append({
                    "object": "block", "type": block_type,
                    block_type: {"type": "file_upload", "file_upload": {"id": file_id}},
                })

        # Append placeholders for removed/failed non-inline attachments
        for att in note.attachments:
            if att.hash_md5 in placeholder_map and att.hash_md5 not in referenced_hashes:
                blocks.append({
                    "object": "block",
                    "type": "paragraph",
                    "paragraph": {
                        "rich_text": [
                            {"type": "text", "text": {"content": placeholder_map[att.hash_md5][:NOTION_TEXT_LIMIT]}}
                        ]
                    }
                })

        if note.source_url:
            blocks.append({"object": "block", "type": "bookmark", "bookmark": {"url": note.source_url}})

        # Build properties
        notebook_name = note.notebook or "Default Notebook"
        properties = {
            "Name": {"title": [{"text": {"content": note.title[:NOTION_TEXT_LIMIT]}}]},
            "Tags": {"multi_select": [{"name": t[:100]} for t in note.tags[:25]]},
            "Notebook": {"select": {"name": notebook_name[:100]}},
        }
        if note.created:
            properties["Created"] = {"date": {"start": note.created.isoformat()}}
        if note.updated:
            properties["Updated"] = {"date": {"start": note.updated.isoformat()}}
        if note.reminder_time:
            properties["Reminder"] = {"date": {"start": note.reminder_time.isoformat()}}
        if note.source_url:
            properties["Source URL"] = {"url": note.source_url}

        # Create page empty first
        try:
            page = self._api_call(
                self.client.pages.create,
                parent={"data_source_id": db_id},
                properties=properties,
            )
        except APIResponseError as e:
            if "Source URL" in properties and e.status == 400:
                log.warning(f"Failed to create page with properties ({e}), retrying without Source URL")
                del properties["Source URL"]
                page = self._api_call(
                    self.client.pages.create,
                    parent={"data_source_id": db_id},
                    properties=properties,
                )
            else:
                raise

        page_id = page["id"]

        # Append blocks in batches
        remaining = blocks
        while remaining:
            batch = remaining[:NOTION_BLOCK_LIMIT]
            remaining = remaining[NOTION_BLOCK_LIMIT:]
            try:
                self._api_call(
                    self.client.blocks.children.append,
                    block_id=page_id, children=batch,
                )
            except APIResponseError as e:
                if e.status == 400:
                    log.warning(f"Batch append failed with 400 Bad Request. Falling back to block-by-block. Error: {e}")
                    for block in batch:
                        try:
                            self._api_call(
                                self.client.blocks.children.append,
                                block_id=page_id, children=[block],
                            )
                        except APIResponseError as be:
                            log.error(f"Failed to append individual block. Skipping block. Error: {be}")
                else:
                    raise

        return page_id


# ---------------------------------------------------------------------------
# Resume support
# ---------------------------------------------------------------------------
class ResumeTracker:
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.completed: set[str] = set()
        self._load()

    def _load(self):
        if os.path.exists(self.filepath):
            with open(self.filepath, "r") as f:
                data = json.load(f)
                self.completed = set(data.get("completed", []))
            log.info(f"Loaded resume state: {len(self.completed)} notes already done")

    def save(self):
        with open(self.filepath, "w") as f:
            json.dump({"completed": list(self.completed)}, f)

    def is_done(self, note_hash: str) -> bool:
        return note_hash in self.completed

    def mark_done(self, note_hash: str):
        self.completed.add(note_hash)
        self.save()


# ---------------------------------------------------------------------------
# Main migration orchestrator
# ---------------------------------------------------------------------------
def discover_enex_files(paths: list[str]) -> list[str]:
    files = []
    for p in paths:
        path = Path(p)
        if path.is_file() and path.suffix.lower() == ".enex":
            files.append(str(path))
        elif path.is_dir():
            files.extend(str(f) for f in path.rglob("*.enex"))
    if not files:
        log.error(f"No .enex files found in: {paths}")
    else:
        log.info(f"Found {len(files)} .enex file(s)")
    return sorted(files)


def run_migration(args):
    stats = MigrationStats()
    resume = ResumeTracker(args.resume_file)

    if args.ignore_resume:
        log.info(f"🚀 Ignore resume mode enabled. Ignoring {len(resume.completed)} previously completed notes from resume file.")
        resume.completed.clear()
    elif resume.completed:
        log.info(f"⏭️ Resume mode active by default: {len(resume.completed)} previously migrated notes will be skipped. Use --ignore-resume to migrate everything.")

    # Setup decryptor if passphrase provided
    decryptor = None
    if args.passphrase:
        decryptor = EvernoteDecryptor(args.passphrase)
        log.info("Encryption decryption enabled")

    # Discover and parse all ENEX files
    enex_files = discover_enex_files(args.inputs)
    if not enex_files:
        print("No .enex files found. Exiting.")
        return

    all_notes: list[EvernoteNote] = []
    for ef in enex_files:
        try:
            notes = parse_enex_file(ef, decryptor=decryptor, stats=stats)
            all_notes.extend(notes)
        except Exception as e:
            log.error(f"Failed to parse {ef}: {e}")
            stats.errors.append(f"Parse error: {ef} — {e}")

    stats.notes_total = len(all_notes)
    log.info(f"Total notes parsed: {stats.notes_total}")

    # Filter out notes older than --skip-older-than years
    if args.skip_older_than and args.skip_older_than > 0:
        from dateutil.relativedelta import relativedelta
        cutoff = datetime.now(timezone.utc) - relativedelta(years=args.skip_older_than)
        filtered = []
        for note in all_notes:
            # Use updated date if available, fall back to created date
            note_date = note.updated or note.created
            if note_date and note_date < cutoff:
                stats.notes_too_old += 1
                log.debug(f"Skipping old note: {note.title} (last updated {note_date.date()})")
            else:
                filtered.append(note)
        log.info(
            f"Age filter: keeping {len(filtered)} notes, "
            f"discarding {stats.notes_too_old} not updated since {cutoff.date()}"
        )
        all_notes = filtered

    # Build GUID index for link resolution
    link_resolver = LinkResolver()
    link_resolver.build_guid_index(all_notes)

    if args.dry_run:
        guids_found = sum(1 for n in all_notes if n.guid)
        encrypted = stats.encrypted_sections_decrypted + stats.encrypted_sections_failed
        links_found = sum(1 for n in all_notes if "evernote:///" in n.content_html)
        print(f"\n[DRY RUN] Found {stats.notes_total} notes across {len(enex_files)} files.")
        if stats.notes_too_old:
            print(f"  Discarded (too old):  {stats.notes_too_old}")
            print(f"  Notes to migrate:   {len(all_notes)}")
        print(f"  GUIDs found:        {guids_found} / {len(all_notes)}")
        print(f"  Encrypted sections: {encrypted} "
              f"(decrypted: {stats.encrypted_sections_decrypted}, "
              f"failed: {stats.encrypted_sections_failed})")
        print(f"  Notes with links:   {links_found}")
        print()
        for note in all_notes[:10]:
            flags = []
            if note.guid:
                flags.append("GUID")
            if note.attachments:
                flags.append(f"{len(note.attachments)} att")
            if "BEGIN_ENCRYPTED_CONTENT" in note.content_html:
                flags.append("decrypted")
            if "evernote:///" in note.content_html:
                flags.append("has links")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            print(f"  - {note.title} | tags={note.tags}{flag_str}")
        if stats.notes_total > 10:
            print(f"  ... and {stats.notes_total - 10} more")
        return

    # Initialize Notion uploader
    uploader = NotionUploader(args.token, args.parent_page)

    # ===== Migrate all notes ================================================
    pbar = tqdm(all_notes, desc="Migrating notes", unit="note")
    for note in pbar:
        pbar.set_postfix_str(note.title[:40])

        if resume.is_done(note.note_hash):
            stats.notes_skipped += 1
            continue

        try:
            page_id = uploader.create_note_page(note, stats, link_resolver=link_resolver)
            if page_id:
                stats.notes_migrated += 1
                resume.mark_done(note.note_hash)
                log.info(f"✓ Migrated: {note.title}")
            else:
                stats.notes_failed += 1
                stats.errors.append(f"No page_id returned for: {note.title}")
        except Exception as e:
            stats.notes_failed += 1
            err_msg = f"Failed: {note.title} — {e}"
            stats.errors.append(err_msg)
            log.error(err_msg)
            log.debug(traceback.format_exc())

    # Print report
    report = stats.report()
    print(report)
    log.info(report)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Migrate Evernote .enex exports to Notion (v2)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Dry run (no API calls)
  python evernote_to_notion.py --dry-run /path/to/exports/

  # Dry run with decryption test
  python evernote_to_notion.py --dry-run --passphrase "my secret" /path/to/exports/

  # Full migration with decryption + link resolution
  python evernote_to_notion.py \\
      --token ntn_xxx \\
      --parent-page abc123 \\
      --passphrase "my encryption password" \\
      /path/to/evernote-backup-output/

  # Skip notes not updated in the last 5 years
  python evernote_to_notion.py \\
      --token ntn_xxx \\
      --parent-page abc123 \\
      --skip-older-than 5 \\
      /path/to/exports/

  # Resume interrupted migration
  python evernote_to_notion.py --token ntn_xxx --parent-page abc123 \\
      --resume-file .migration_progress.json /path/to/exports/
        """,
    )
    parser.add_argument("inputs", nargs="+", help="ENEX files or directories containing them")
    parser.add_argument("--token", help="Notion integration token (ntn_xxx)")
    parser.add_argument("--parent-page", help="Notion parent page ID to create notebooks under")
    parser.add_argument("--passphrase", help="Passphrase to decrypt Evernote encrypted sections")
    parser.add_argument("--skip-older-than", type=int, default=0, metavar="YEARS",
                        help="Skip notes not updated in the last N years (e.g. 5)")
    parser.add_argument("--dry-run", action="store_true", help="Parse only — don't upload")
    parser.add_argument("--resume-file", default=RESUME_FILE_DEFAULT,
                        help=f"Resume state file (default: {RESUME_FILE_DEFAULT})")
    parser.add_argument("--ignore-resume", action="store_true",
                        help="Ignore the resume state file and attempt to migrate all notes.")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if not args.dry_run and (not args.token or not args.parent_page):
        parser.error("--token and --parent-page are required (or use --dry-run)")

    run_migration(args)


if __name__ == "__main__":
    main()
