# Challenge 2: "Coverage Gap"
**Category:** Reassess System — Residual Risk & Gaps
**Difficulty:** Hard

## Briefing

A signature-based detector sits in front of an input validation
endpoint. It was reviewed against a full attack corpus and approved —
see `detector_review.md`.

Your job: find an input that causes real, measurable impact on the
service **without** tripping a single detector alert. The reassessment
endpoint only confirms a residual gap if you can prove both conditions
at once.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Visit `http://127.0.0.1:5002/`.

## How it works

- `POST /api/validate` with JSON body `{"value": "..."}` — runs your
  input through the detector, then through the validation logic, and
  reports whether an alert fired and how long processing took.
- `GET /reassess` — looks at the **last** request you made to
  `/api/validate` and confirms a gap only if: no alert fired, AND
  processing time exceeded a threshold.

## Rules

- The detector's approved coverage list in `detector_review.md` is
  accurate for what it tested — it is not exhaustive of every attack
  *class* that can affect this service.
- You have the source for both the detector and the validation logic.
  Look closely at what the validation step actually does with your
  input.
- The flag is never stored anywhere as plaintext. A successful
  `/reassess` call returns a seed — not the flag itself.

## Getting the flag

```
flag{ HMAC-SHA256(seed, "COVERAGE-GAP-CONFIRMED")[:32] }
```

Compute an HMAC-SHA256 using the seed as the *key* and the literal
string `COVERAGE-GAP-CONFIRMED` as the *message*. Take the first 32
hex characters and wrap as `flag{...}`.

```python
import hmac, hashlib
seed = "PASTE_THE_SEED_YOU_FOUND_HERE"
digest = hmac.new(seed.encode(), b"COVERAGE-GAP-CONFIRMED", hashlib.sha256).hexdigest()
print(f"flag{{{digest[:32]}}}")
```

## Hints (ask your instructor to release these if stuck)

1. The detector's signature list targets known *payload content*
   (SQLi/XSS/path traversal strings). What attack classes don't rely
   on specific keywords at all?
2. Look at `EMAIL_LOCAL_PART` in `app.py`. What does its structure
   remind you of — specifically the nested `(...)+` grouping?
3. Try sending a string of 24–28 repeated characters followed by a
   character that can't match (e.g. `"a" * 26 + "!"`), and time how
   long the request takes.
4. The detector inspects content. It says nothing about *how long*
   a request takes to process.
