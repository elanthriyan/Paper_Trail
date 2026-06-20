# Challenge 3: "Reassessment Replay"
**Category:** Reassess System — Residual Risk & Gaps
**Difficulty:** Hard (multi-stage)

## Briefing

Two services share the same object store: a primary API that was
fully reviewed and hardened, and a legacy reporting service that was
deliberately left out of scope pending deprecation.

No single bug in either service gets you anywhere on its own. The
residual risk lives in the **gap between** two independently-reviewed
components. Re-assess them as a system, not in isolation.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Visit `http://127.0.0.1:5003/`.

## You're given

- `app.py` — full source for both services.
- `access_control_review.md` — the prior review's findings and scope.
- `support_tickets.log` — an old support ticket, left for reference.
- One working login: `alice` / `alice123`.

## Rules

- `/api/objects/<id>` (the primary API) is exactly as secure as the
  review claims. Don't waste time looking for a bug there — there
  isn't one.
- Somewhere in this bundle is a credential that was supposed to stop
  working after a rotation event, but doesn't work *everywhere* it
  should have stopped working.
- Object `3` is marked `restricted` and is the target. It is owned by
  a user you don't have credentials for.
- The flag is never stored as plaintext anywhere. A successful chain
  ends with the service returning a seed — not the flag itself.

## Getting the flag

```
flag{ HMAC-SHA256(seed, "CHAIN-REPLAY-VERIFIED")[:32] }
```

```python
import hmac, hashlib
seed = "PASTE_THE_SEED_YOU_FOUND_HERE"
digest = hmac.new(seed.encode(), b"CHAIN-REPLAY-VERIFIED", hashlib.sha256).hexdigest()
print(f"flag{{{digest[:32]}}}")
```

## Hints (ask your instructor to release these if stuck)

1. Log in as alice first. Try her token against both `/api/objects/3`
   and `/api/reports/3`. Note exactly *why* each one rejects you —
   the reasons are different.
2. `support_tickets.log` isn't just flavor text. Read it carefully.
3. The two endpoints validate tokens differently. One checks a
   revocation list. Does the other one?
4. Even with a valid-shaped token, `/api/reports` scopes by
   department, not by individual ownership. Whose department does the
   leaked token belong to?
