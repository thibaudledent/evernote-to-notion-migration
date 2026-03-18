#!/usr/bin/env python3
"""
Test suite for the Evernote → Notion migration script.

Generates sample .enex files covering all features and runs dry-run tests:
  1. Basic parsing (titles, tags, attachments, reminders)
  2. GUID extraction (for link resolution)
  3. Encrypted content decryption (ENC0 / AES-128-CBC)
  4. Internal link detection
  5. Multiple encrypted sections in one note

Usage:
    python test_migration.py
    python test_migration.py --with-encryption   # also tests decryption
"""

import argparse
import base64
import hashlib
import hmac
import os
import sys
import textwrap

# ---------------------------------------------------------------------------
# Helper: build a real ENC0 encrypted payload for testing
# ---------------------------------------------------------------------------
def build_enc0_payload(plaintext: str, passphrase: str) -> str:
    """Build a valid ENC0 encrypted payload and return as base64 string."""
    try:
        from Crypto.Cipher import AES
    except ImportError:
        print("WARNING: pycryptodome not installed — skipping encryption test")
        return ""

    password = passphrase.encode("utf-8")
    salt = os.urandom(16)
    salt_hmac = os.urandom(16)
    iv = os.urandom(16)

    # Derive keys (same as Evernote ENC0)
    key = hashlib.pbkdf2_hmac("sha256", password, salt, 50000, 16)
    key_hmac = hashlib.pbkdf2_hmac("sha256", password, salt_hmac, 50000, 16)

    # PKCS7 pad
    data = plaintext.encode("utf-8")
    pad_len = 16 - (len(data) % 16)
    padded = data + bytes([pad_len] * pad_len)

    # Encrypt
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded)

    # Build payload: ENC0 + salt + salt_hmac + iv + ciphertext + hmac_digest
    payload = b"ENC0" + salt + salt_hmac + iv + ciphertext
    h = hmac.new(key_hmac, digestmod=hashlib.sha256)
    h.update(payload)
    payload += h.digest()

    return base64.b64encode(payload).decode("ascii")


# ---------------------------------------------------------------------------
# Sample ENEX content
# ---------------------------------------------------------------------------
SAMPLE_PASSPHRASE = "test-password-123"

def build_sample_enex(include_encryption: bool = False) -> str:
    """Build a comprehensive sample .enex file."""

    # Build encrypted payloads if requested
    enc_block_1 = ""
    enc_block_2 = ""
    encrypted_note = ""

    if include_encryption:
        enc_block_1 = build_enc0_payload(
            "<p>My secret API key: sk-abc123def456</p>",
            SAMPLE_PASSPHRASE,
        )
        enc_block_2 = build_enc0_payload(
            "<p>Bank account: FR76 1234 5678 9012 3456 789</p>",
            SAMPLE_PASSPHRASE,
        )

        if enc_block_1 and enc_block_2:
            encrypted_note = f"""
  <note>
    <title>Secret Credentials</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <p>Some public text before the secrets.</p>
  <en-crypt cipher="AES" length="128">{enc_block_1}</en-crypt>
  <p>Text between two encrypted sections.</p>
  <en-crypt cipher="AES" length="128">{enc_block_2}</en-crypt>
  <p>Public text after the secrets.</p>
</en-note>]]></content>
    <created>20250110T090000Z</created>
    <updated>20250110T090000Z</updated>
    <tag>credentials</tag>
    <tag>secret</tag>
    <guid>f1e2d3c4-b5a6-9788-0000-111122223333</guid>
  </note>"""

    # Note with an internal link to "Secret Credentials"
    note_with_link = """
  <note>
    <title>Master Index</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <h1>My Important Notes</h1>
  <p>Link to credentials: <a href="evernote:///view/12345678/s123/f1e2d3c4-b5a6-9788-0000-111122223333/f1e2d3c4-b5a6-9788-0000-111122223333">Secret Credentials</a></p>
  <p>Link to meeting notes: <a href="evernote:///view/12345678/s123/a1b2c3d4-e5f6-7890-abcd-ef1234567890/a1b2c3d4-e5f6-7890-abcd-ef1234567890">Q4 Meeting</a></p>
</en-note>]]></content>
    <created>20250315T120000Z</created>
    <updated>20250315T120000Z</updated>
    <tag>index</tag>
    <guid>00000000-aaaa-bbbb-cccc-ddddeeee1111</guid>
  </note>"""

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE en-export SYSTEM "http://xml.evernote.com/pub/evernote-export4.dtd">
<en-export export-date="20250316T000000Z" application="Evernote" version="10.0">

  <note>
    <title>Q4 Planning Meeting</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <h1>Q4 Planning Meeting</h1>
  <p>Attendees: Alice, Bob, Charlie</p>
  <ul>
    <li>Review Q3 metrics</li>
    <li>Set Q4 goals</li>
    <li>Budget allocation</li>
  </ul>
  <en-todo checked="true"/>Complete budget proposal
  <en-todo checked="false"/>Schedule follow-up
  <hr/>
  <blockquote>Important: deadline is December 15th</blockquote>
</en-note>]]></content>
    <created>20250315T140000Z</created>
    <updated>20250315T160000Z</updated>
    <tag>work</tag>
    <tag>meeting</tag>
    <tag>q4-planning</tag>
    <note-attributes>
      <reminder-time>20250320T090000Z</reminder-time>
      <source-url>https://example.com/meeting</source-url>
    </note-attributes>
    <guid>a1b2c3d4-e5f6-7890-abcd-ef1234567890</guid>
  </note>

  <note>
    <title>Chocolate Cake Recipe</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <h2>Chocolate Cake</h2>
  <p>A rich and moist chocolate cake.</p>
  <h3>Ingredients</h3>
  <ul>
    <li>2 cups flour</li>
    <li>1.5 cups sugar</li>
    <li>3/4 cup cocoa powder</li>
    <li>2 eggs</li>
  </ul>
  <h3>Instructions</h3>
  <ol>
    <li>Preheat oven to 350F</li>
    <li>Mix dry ingredients</li>
    <li>Add wet ingredients</li>
    <li>Bake for 30 minutes</li>
  </ol>
</en-note>]]></content>
    <created>20250101T120000Z</created>
    <updated>20250101T120000Z</updated>
    <tag>recipes</tag>
    <tag>baking</tag>
    <guid>bbbbbbbb-1111-2222-3333-444455556666</guid>
  </note>

  <note>
    <title>Python Logger Snippet</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <p>Custom logging setup:</p>
  <pre>import logging

def setup_logger(name):
    logger = logging.getLogger(name)
    handler = logging.StreamHandler()
    fmt = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')
    handler.setFormatter(fmt)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger</pre>
</en-note>]]></content>
    <created>20250210T080000Z</created>
    <tag>code</tag>
    <tag>python</tag>
    <guid>cccccccc-dddd-eeee-ffff-000011112222</guid>
  </note>

  <note>
    <title>Photo from Trip</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <p>Here is an attached image:</p>
  <en-media hash="abc123def456" type="image/png"/>
  <p>Beautiful view from the mountain.</p>
</en-note>]]></content>
    <created>20250301T100000Z</created>
    <tag>travel</tag>
    <tag>photos</tag>
    <guid>dddddddd-eeee-ffff-0000-111122223333</guid>
    <resource>
      <data encoding="base64">iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==</data>
      <mime>image/png</mime>
      <resource-attributes>
        <file-name>mountain_view.png</file-name>
      </resource-attributes>
    </resource>
  </note>

  <note>
    <title>Note Without GUID</title>
    <content><![CDATA[<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <p>This note was exported with native Evernote export, no GUID.</p>
</en-note>]]></content>
    <created>20250312T150000Z</created>
    <tag>misc</tag>
  </note>
{encrypted_note}
{note_with_link}
</en-export>
"""


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------
def run_tests(with_encryption: bool):
    os.makedirs("test_data", exist_ok=True)
    enex_path = "test_data/sample_notebook.enex"

    enex_content = build_sample_enex(include_encryption=with_encryption)
    with open(enex_path, "w", encoding="utf-8") as f:
        f.write(enex_content)

    print("=" * 60)
    print("  EVERNOTE → NOTION MIGRATION TEST SUITE")
    print("=" * 60)

    # ---- Test 1: Basic dry run ----
    print("\n── Test 1: Basic parsing (dry run, no decryption) ──\n")
    exit_code = os.system(f"{sys.executable} evernote_to_notion.py --dry-run {enex_path}")
    assert exit_code == 0, "Test 1 FAILED: dry run returned non-zero exit code"
    print("\n✓ Test 1 passed: basic parsing works\n")

    # ---- Test 2: Dry run with decryption ----
    if with_encryption:
        print("── Test 2: Parsing with decryption ──\n")
        exit_code = os.system(
            f'{sys.executable} evernote_to_notion.py --dry-run '
            f'--passphrase "{SAMPLE_PASSPHRASE}" {enex_path}'
        )
        assert exit_code == 0, "Test 2 FAILED: dry run with decryption returned non-zero"
        print("\n✓ Test 2 passed: decryption works\n")

        # ---- Test 3: Wrong passphrase ----
        print("── Test 3: Wrong passphrase (should show failed decryption) ──\n")
        exit_code = os.system(
            f'{sys.executable} evernote_to_notion.py --dry-run '
            f'--passphrase "wrong-password" {enex_path}'
        )
        assert exit_code == 0, "Test 3 FAILED: script should not crash on wrong passphrase"
        print("\n✓ Test 3 passed: wrong passphrase handled gracefully\n")
    else:
        print("── Test 2 & 3: Skipped (run with --with-encryption to test) ──\n")

    # ---- Test 4: Programmatic validation ----
    print("── Test 4: Programmatic validation ──\n")

    # Import the module to test directly
    sys.path.insert(0, ".")
    from evernote_to_notion import (
        parse_enex_file, EvernoteDecryptor, LinkResolver, MigrationStats
    )

    stats = MigrationStats()
    decryptor = EvernoteDecryptor(SAMPLE_PASSPHRASE) if with_encryption else None
    notes = parse_enex_file(enex_path, decryptor=decryptor, stats=stats)

    expected_count = 7 if with_encryption else 6
    assert len(notes) == expected_count, f"Expected {expected_count} notes, got {len(notes)}"
    print(f"  ✓ Parsed {len(notes)} notes correctly")

    # Check GUIDs
    notes_with_guid = [n for n in notes if n.guid]
    expected_guids = 6 if with_encryption else 5
    assert len(notes_with_guid) == expected_guids, (
        f"Expected {expected_guids} GUIDs, got {len(notes_with_guid)}"
    )
    print(f"  ✓ Found {len(notes_with_guid)} GUIDs (1 note intentionally has none)")

    # Check tags
    meeting_note = next(n for n in notes if n.title == "Q4 Planning Meeting")
    assert meeting_note.tags == ["work", "meeting", "q4-planning"], (
        f"Tags mismatch: {meeting_note.tags}"
    )
    print(f"  ✓ Tags preserved: {meeting_note.tags}")

    # Check reminder
    assert meeting_note.reminder_time is not None, "Reminder not parsed"
    print(f"  ✓ Reminder preserved: {meeting_note.reminder_time}")

    # Check source URL
    assert meeting_note.source_url == "https://example.com/meeting", (
        f"Source URL mismatch: {meeting_note.source_url}"
    )
    print(f"  ✓ Source URL preserved: {meeting_note.source_url}")

    # Check attachment
    photo_note = next(n for n in notes if n.title == "Photo from Trip")
    assert len(photo_note.attachments) == 1, f"Expected 1 attachment, got {len(photo_note.attachments)}"
    assert photo_note.attachments[0].filename == "mountain_view.png"
    print(f"  ✓ Attachment preserved: {photo_note.attachments[0].filename} ({photo_note.attachments[0].size} bytes)")

    # Check link resolver
    link_resolver = LinkResolver()
    link_resolver.build_guid_index(notes)
    assert link_resolver.has_guids(), "GUID index should not be empty"
    print(f"  ✓ GUID index has {len(link_resolver.guid_to_title)} entries")

    # Check link detection
    master_note = next(n for n in notes if n.title == "Master Index")
    assert "evernote:///" in master_note.content_html, "Internal links not found"
    import re
    link_count = len(re.findall(r'evernote:///view/', master_note.content_html))
    assert link_count == 2, f"Expected 2 internal links, found {link_count}"
    print(f"  ✓ Internal links detected: {link_count} links in Master Index")

    # Check encryption
    if with_encryption:
        secret_note = next(n for n in notes if n.title == "Secret Credentials")
        assert "BEGIN_ENCRYPTED_CONTENT" in secret_note.content_html, (
            "Decrypted markers not found"
        )
        marker_count = secret_note.content_html.count("BEGIN_ENCRYPTED_CONTENT")
        assert marker_count == 2, f"Expected 2 decrypted sections, found {marker_count}"
        assert "sk-abc123def456" in secret_note.content_html, "First secret not decrypted"
        assert "FR76 1234 5678" in secret_note.content_html, "Second secret not decrypted"
        assert stats.encrypted_sections_decrypted == 2, (
            f"Expected 2 decrypted, got {stats.encrypted_sections_decrypted}"
        )
        assert stats.encrypted_sections_failed == 0, (
            f"Expected 0 failures, got {stats.encrypted_sections_failed}"
        )
        print(f"  ✓ Encryption: {stats.encrypted_sections_decrypted} sections decrypted, "
              f"{stats.encrypted_sections_failed} failed")

    print(f"\n✓ Test 4 passed: all programmatic assertions passed\n")

    # ---- Summary ----
    print("=" * 60)
    print("  ALL TESTS PASSED")
    print("=" * 60)
    print()
    print("Next steps:")
    print("  1. Export your Evernote data:")
    print("       evernote-backup init-db && evernote-backup sync")
    print("       evernote-backup export --add-guid output_dir/")
    print()
    print("  2. Back up existing Notion content:")
    print("       Settings → Export all workspace content → Markdown & CSV")
    print()
    print("  3. Dry run against your real data:")
    print(f'       python evernote_to_notion.py --dry-run --passphrase "xxx" output_dir/')
    print()
    print("  4. Small batch test (5-10 notes):")
    print('       python evernote_to_notion.py --token ntn_xxx --parent-page PAGE_ID test.enex')
    print()


def main():
    parser = argparse.ArgumentParser(description="Test the migration script")
    parser.add_argument("--with-encryption", action="store_true",
                        help="Include encryption/decryption tests (requires pycryptodome)")
    args = parser.parse_args()
    run_tests(with_encryption=args.with_encryption)


if __name__ == "__main__":
    main()
