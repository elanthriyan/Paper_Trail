# CTF Set: Reassess System — Identify Residual Risks and Gaps

Three independent, locally-run challenges. Each has its own folder,
its own port, and its own flag. They don't depend on each other —
solve in any order.

| # | Challenge | Folder | Port | Vulnerability class |
|---|-----------|--------|------|----------------------|
| 1 | The Audit That Missed It | `challenge1/` | 5001 | Path traversal via Unicode normalization order bug |
| 2 | Coverage Gap | `challenge2/` | 5002 | ReDoS — detector blind spot outside its signature corpus |
| 3 | Reassessment Replay | `challenge3/` | 5003 | Chained: stale credential + inconsistent token revocation + missing object-type filtering |

## Quick start (each challenge, same pattern)

```bash
cd challenge1   # or challenge2 / challenge3
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Each app binds to `127.0.0.1` only on its own port, so you can run
all three at once in separate terminals without conflicts.

Each folder has its own `README.md` with the full briefing, rules,
and flag-derivation steps for that challenge — start there.

## Flag format

All three flags follow the same pattern: a successful exploit returns
a **seed value**, never the flag itself. You compute the flag yourself:

```
flag{ HMAC-SHA256(seed, <challenge-specific label>)[:32] }
```

The label differs per challenge (given in each challenge's README).
Submit each resulting `flag{...}` to the leaderboard separately.

## All the Best
