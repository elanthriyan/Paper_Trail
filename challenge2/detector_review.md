# Detector Coverage Review — Input Validation Service

**Review ID:** AUD-2026-0114
**Component:** Signature-based request detector (`SIGNATURES` list in `app.py`)
**Status:** APPROVED

## Tested attack classes

| Class | Example payload | Detected? |
|-------|------------------|-----------|
| SQL Injection (UNION-based) | `' UNION SELECT username,password FROM users--` | ✅ Yes |
| SQL Injection (boolean-based) | `' OR 1=1--` | ✅ Yes |
| SQL Injection (destructive) | `'; DROP TABLE users;--` | ✅ Yes |
| Reflected XSS | `<script>alert(1)</script>` | ✅ Yes |
| XSS via event handler | `<img src=x onerror=alert(1)>` | ✅ Yes |
| Path traversal | `../../etc/passwd` | ✅ Yes |

## Reviewer notes

All payloads from the team's standard attack corpus (OWASP Top 10
representative samples) were submitted against `/api/validate` and
correctly flagged by the detector with `alert_triggered: true`.

No bypasses were found during this review cycle using standard
encoding evasion (URL-encoding, case variation, comment injection,
whitespace substitution).

**Conclusion:** Detector coverage is considered adequate for this
endpoint's current threat model. No findings raised.

*Reviewer: Detection Engineering*
*Methodology: signature corpus replay, 140 payloads, automated*
*Next review: Q1 2027*
