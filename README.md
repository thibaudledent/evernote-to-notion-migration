# Evernote → Notion Migration Tool

Migrates Evernote `.enex` exports to Notion via the **official Notion API**, with automatic attachment compression, encrypted content decryption, and internal note link resolution.

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                    .enex files (input)                       │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐                    │
│  │Notebook A│  │Notebook B│  │Notebook C│  ...               │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘                    │
│       └─────────────┼─────────────┘                          │
│                     ▼                                        │
│  ┌───────────────────────────────────────────────────────┐   │
│  │ Encryption Decryptor (--passphrase)                   │   │
│  │ Finds all <en-crypt> blocks in each note, decrypts    │   │
│  │ AES-128-CBC (ENC0 format), wraps in markers:          │   │
│  │   --- BEGIN_ENCRYPTED_CONTENT ---                     │   │
│  │   decrypted text                                      │   │
│  │   --- END_ENCRYPTED_CONTENT ---                       │   │
│  │ Handles multiple encrypted sections per note.         │   │
│  └───────────────────┬───────────────────────────────────┘   │
│                      ▼                                       │
│           ┌──────────────────┐                               │
│           │   ENEX Parser    │  (lxml)                       │
│           │  - title, body   │                               │
│           │  - tags, dates   │                               │
│           │  - GUID          │  ← from evernote-backup       │
│           │  - attachments   │                               │
│           │  - reminders     │                               │
│           └────────┬─────────┘                               │
│                    ▼                                         │
│     ┌──────────────────────────┐                             │
│     │  Attachment Processor    │                             │
│     │  ≤5MB? → pass through    │                             │
│     │  >5MB? → compress:       │                             │
│     │    img → JPEG/WebP       │  (Pillow)                   │
│     │    pdf → Ghostscript     │  (gs)                       │
│     │    other → zip           │                             │
│     │  still >5MB? → remove    │                             │
│     └────────────┬─────────────┘                             │
│                  ▼                                           │
│  ┌───────────────────────────────────────────────────────┐   │
│  │ Link Resolver (single pass)                           │   │
│  │ Replaces evernote:/// links with placeholders:        │   │
│  │   [INTERNAL LINK → Target Note Title]                 │   │
│  │ Uses GUID → title index built during parsing.         │   │
│  └───────────────────┬───────────────────────────────────┘   │
│                      ▼                                       │
│  ┌───────────────────────────────────────────────────────┐   │
│  │ Create Notion pages                                   │   │
│  │ - A single database for all notes                     │   │
│  │ - Original notebooks are saved as a Select property   │   │
│  │ - Tags as multi-select properties                     │   │
│  │ - Upload attachments via File Upload API              │   │
│  └───────────────────┬───────────────────────────────────┘   │
│                      ▼                                       │
│     ┌──────────────────────────┐                             │
│     │  Resume Tracker          │  JSON state file            │
│     │  + Migration Report      │  for crash recovery         │
│     └──────────────────────────┘                             │
└──────────────────────────────────────────────────────────────┘
```

## How Notion Structure Looks After Migration

```
📄 Evernote Migration (parent page you create)
└── 📊 📒 Evernote Notes (single database for all notes)
    ├── 📄 Meeting 2024-01-15  [Notebook: Work Notes] [Tags: work, meeting] [Reminder: 2024-01-20]
    ├── 📄 Project Plan        [Notebook: Work Notes] [Tags: work, project]
    │       └── ... [INTERNAL LINK → Meeting 2024-01-15] ...
    ├── 📄 Secret Note         [Notebook: Personal]
    │       └── --- BEGIN_ENCRYPTED_CONTENT ---
    │           my decrypted secret text
    │           --- END_ENCRYPTED_CONTENT ---
    └── ...
```

The database has columns: **Name, Tags, Notebook (Select property), Created, Updated, Reminder, Source URL**.

---

## Prerequisites

### Python virtual environment and dependencies

```bash
# Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Linux / macOS
# .venv\Scripts\activate         # Windows

# Install dependencies
pip install -r requirements.txt
```

All subsequent commands assume the virtual environment is active. You can deactivate it at any time with `deactivate`.

### System dependencies (optional)

```bash
# For PDF compression

# Ubuntu/Debian
sudo apt-get install ghostscript

# Arch Linux
sudo pacman -S ghostscript

# macOS
brew install ghostscript
```

Ghostscript is optional — if absent, PDFs >5MB will be zipped or removed.

---

## Setup Instructions

### Step 1 (optional): Back up your existing Notion content

**Do this before running the migration.** Since you may already have notes in Notion:

1. Go to **Settings → Workspace (Settings section) → Export all workspace content**
2. Choose **Markdown & CSV** format
3. Toggle **Include subpages** on
4. Save the resulting zip file somewhere safe

The migration script only **adds** content under a parent page you designate — it never touches your existing Notion pages. If something goes wrong, just delete the parent page. Your existing content stays intact.

### Step 2: Export from Evernote (recommended method)

Use `evernote-backup` instead of Evernote's native export for two benefits:
- Includes note **GUIDs** (required for resolving internal links)
- Exports **all notebooks at once** instead of one at a time

```bash
# Inside your activated virtual environment
pip install evernote-backup
evernote-backup init-db
evernote-backup sync                          # downloads everything
evernote-backup export --add-guid output_dir/ # ENEX with GUIDs
```

You should also do a native Evernote export as a second backup. They produce the same ENEX format with the same content — `evernote-backup` just adds `<guid>` tags and handles bulk export.

If you don't care about internal link resolution, the native Evernote export works fine too. Everything else (tags, attachments, reminders, encryption) works with either export method.

### Step 3: Create a parent page in Notion

1. Create a new page in Notion (e.g. "Evernote Migration")
2. Copy the page ID from the URL:
   ```
   https://www.notion.so/My-Page-abc123def456...
                                  ^^^^^^^^^^^^^^^^
                                  This is the page ID
   ```
   The page ID is the 32-character hex string at the end of the URL.

### Step 4: Create a Notion Integration

1. Go to https://www.notion.so/my-integrations
2. Click **"New integration"**
3. Name it (e.g. "Evernote Migration")
4. Select your workspace
5. Under **Capabilities**, enable:
   - Read content
   - Update content
   - Insert content
6. Copy the **Internal Integration Secret** (starts with `ntn_`)
7. Under content access, grant access to newly created page (Step 3)

---

## Running the Migration

### Step 1: Dry run — verify parsing (no API calls)

```bash
python evernote_to_notion.py --dry-run /path/to/enex/files/
```

This parses all files and shows: note count, GUIDs found, encrypted sections (will be 0, see step 2), internal links.

### Step 2: Dry run with decryption test

If you have encrypted notes:

```bash
python evernote_to_notion.py --dry-run --passphrase "my password" /path/to/enex/files/
```

Verify the "Encrypted sections" counters — decrypted count should match what you expect, failed should be 0.

### Step 3: Test with a small batch

Export 5-10 test notes to a separate `.enex` file:

```bash
python evernote_to_notion.py \
    --token ntn_YOUR_TOKEN \
    --parent-page YOUR_PAGE_ID \
    --passphrase "my password" \
    test_notes.enex
```

Check Notion to verify: notes appear in a database, tags are multi-select, attachments are inline, encrypted content is decrypted with markers, dates are correct.

### Step 4: Full migration

```bash
python evernote_to_notion.py \
    --token ntn_YOUR_TOKEN \
    --parent-page YOUR_PAGE_ID \
    --passphrase "my encryption password" \
    --skip-older-than 5 \
    /path/to/evernote-backup-output/
```

`--skip-older-than 5` discards notes not updated in the last 5 years. The filter uses the note's `updated` date (falls back to `created` if no update date exists). Notes without any date are always kept. You can adjust the number of years to your liking, or omit the flag entirely to migrate everything.

Use `--dry-run` first to see how many notes would be discarded before committing:

```bash
python evernote_to_notion.py --dry-run --skip-older-than 5 /path/to/exports/
```

### Resume after interruption

The tool auto-saves progress. Just re-run the same command:

```bash
python evernote_to_notion.py \
    --token ntn_YOUR_TOKEN \
    --parent-page YOUR_PAGE_ID \
    --passphrase "my encryption password" \
    --resume-file .migration_progress.json \
    /path/to/enex/files/
```

### Encrypted content decryption (`--passphrase`)

- Decrypts all `<en-crypt>` blocks using AES-128-CBC (ENC0 format, post-2014)
- Uses PBKDF2-HMAC-SHA256 with 50,000 iterations for key derivation
- Verifies HMAC integrity before decrypting (detects wrong passphrase)
- Handles **multiple encrypted sections per note** in a single pass
- Wraps decrypted content with `--- BEGIN_ENCRYPTED_CONTENT ---` / `--- END_ENCRYPTED_CONTENT ---` markers in Notion
- Requires `pycryptodome` (included in requirements.txt)

### Internal link resolution (single pass)

- Requires GUIDs in ENEX (use `evernote-backup export --add-guid`)
- During parsing, builds a GUID → note title index from all notes
- Replaces `evernote:///view/...` links with readable placeholders:
  - Known target: `[INTERNAL LINK → Q4 Meeting]`
  - Unknown GUID: `[INTERNAL LINK → unknown note (a1b2c3d4)]`
- Handles both `<a href="evernote:///...">` wrapped links and bare URLs
- All resolution happens during parsing — verify with `--dry-run` before uploading
- If no GUIDs are found, `evernote:///` URLs are left as-is (no data loss)

---

## Safety Model

The migration script is **purely additive**:

- Everything is created under the parent page you specify
- **No existing Notion content is ever modified or deleted**
- If the migration is a mess: delete the parent page → everything is gone
- Your existing Notion notes are completely untouched

Combined with the manual Notion export (Step 1 above), you have a complete safety net.

---

## Migration Report

At the end, the script prints a report like:

```
============================================================
  MIGRATION REPORT
============================================================
  Notes total:              1042
  Notes migrated:           850
  Notes skipped (resumed):  0
  Notes skipped (too old):  184
  Notes failed:             4
------------------------------------------------------------
  Attachments total:        523
  Attachments uploaded:      501
  Attachments compressed:   47
  Attachments removed:      22
------------------------------------------------------------
  Encrypted decrypted:      15
  Encrypted failed:         0
------------------------------------------------------------
  Links resolved:           89
  Links unresolved:         3
------------------------------------------------------------
  Errors encountered:       4

  Error details:
    1. Failed: Web Clip 2019 — API block limit exceeded
    ...
============================================================
```

---

## Logging

- **Console**: progress bar + key events
- **`migration.log`**: full detail log (all API calls, compression results, errors)
- **Final report**: printed to console and logged

---

## Troubleshooting

**"Rate limited" warnings**: Normal. The script auto-retries with exponential backoff.

**"HMAC verification failed"**: Wrong passphrase for encrypted content.

**"No GUIDs found"**: You exported with Evernote's native export. Internal links won't be resolved but everything else works fine. Re-export with `evernote-backup export --add-guid` if you need links.

**"en-crypt block is not ENC0 format"**: Content encrypted before 2014 uses RC2, which this script doesn't support. Decrypt those manually in Evernote before exporting.

**Resume state corrupted**: Delete `.migration_progress.json` to start fresh.

---

## Limitations

- Notion API has a 3 requests/second rate limit — 1000+ notes takes hours
- Complex web clips may lose formatting (Evernote stores raw HTML)
- Pre-2014 RC2 encrypted notes are not decryptable (only ENC0/AES)
- Evernote OCR / image search has no Notion equivalent
- Notebook stacks are flattened (all notes share the same database and use the "Notebook" Select property)
- Calendar view for reminders must be added manually to the database after migration
