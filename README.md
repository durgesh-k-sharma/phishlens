# PhishLens

Upload an `.eml` file and get a 0-100 risk score with the reasons behind it.

## Run

Needs Python 3.10 or later.

    python -m venv .venv
    source .venv/bin/activate      # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    streamlit run app.py
    pytest

## What it checks

| Area | Signals |
|---|---|
| Headers | Reply-To and Return-Path mismatch, brand in display name, lookalike sender |
| Links | Text and destination differ, raw IP, `@` trick, shorteners, script links, lookalikes |
| Authentication | SPF, DKIM and DMARC results |
| Attachments | Executables, macro and HTML files, archives, double extensions |

Each kind of problem counts once. Scores of 25 or more are **Suspicious**; 55 or more are **High risk**.
Points are hand-picked, so tune them in `analyzer/checks.py` against your own mail.

## Layout

- `analyzer/parser.py`: reads the email
- `analyzer/domains.py`: lookalike detection
- `analyzer/checks.py`: one function per area; add new ones to `CHECKS`
- `analyzer/core.py`: scoring and the `analyze()` entry point
- `app.py`: Streamlit interface

## Limits

- SPF, DKIM and DMARC are **read from headers**, not verified. Trust them only if your
  mail server added the topmost `Authentication-Results` header.
- Domain parsing uses a short suffix list, and lookalike rules can give false positives.
- Archives are not opened, links are not visited, and attachments are not malware-scanned.
- A low score does not mean an email is safe.

The samples are made up. `bad_attachment.eml` holds harmless placeholder text,
though antivirus tools may still flag its filename.
