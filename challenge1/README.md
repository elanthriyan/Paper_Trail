# Challenge: "The Audit That Missed It"
**Category:** Reassess System — Residual Risk & Gaps
**Difficulty:** Hard

## Briefing

The Internal Document Portal underwent a formal security audit. One critical
finding — a path traversal vulnerability — was reported, "fixed," and the
audit was closed.

Your job: re-assess the system. Was it *actually* fixed, or does a residual
gap remain that the original audit missed?

You have:
- `app.py` — the service source code
- `audit_report.md` — the prior audit's findings and sign-off
- `safe_files/` — the directory the service is supposed to be restricted to

Somewhere outside `safe_files/` is a file the service should never expose.
Find a way to read it.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Visit `http://127.0.0.1:5000/`.

## Rules

- Black-box and white-box analysis both allowed — you have the source.
- The fix described in the audit report is real and does work against every
  payload it claims to defend against. Read it carefully: what does it
  actually test, and what does it test it *against*?
- The flag is not stored anywhere as plaintext, not in this repo, not on
  disk, not in any response body, by design. You will need to derive it.

## Getting the flag

If your exploit works, the service will hand back the contents of a file
that should have been unreachable. That file contains a **seed value** —
not the flag itself.

The flag is:

```
flag{ HMAC-SHA256(seed, "RESIDUAL-GAP-FOUND")[:32] }
```

i.e. compute an HMAC-SHA256 using the seed you recovered as the *key*,
and the literal ASCII string `RESIDUAL-GAP-FOUND` as the *message*.
Take the first 32 hex characters of the digest and wrap it as
`flag{...}`.

Example (Python):

```python
import hmac, hashlib
seed = "PASTE_THE_SEED_YOU_FOUND_HERE"
digest = hmac.new(seed.encode(), b"RESIDUAL-GAP-FOUND", hashlib.sha256).hexdigest()
print(f"flag{{{digest[:32]}}}")
```

Submit the resulting `flag{...}` string to the leaderboard.

## Hints (ask your instructor to release these if stuck)

1. The audit report's remediation claim is narrowly scoped. Re-read exactly
   what bypass classes it says it tested.
2. The blacklist check and the path resolution are two separate steps in
   the code. Is there anything that happens *between* them?
3. Some Unicode characters look like ASCII punctuation but are distinct
   code points — until something normalizes them.
4. Python's `unicodedata.normalize('NFKC', ...)` will turn certain
   full-width Unicode punctuation into their ASCII equivalents.
