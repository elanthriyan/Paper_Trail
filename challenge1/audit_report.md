# Internal Security Audit Report — Document Portal Service
**Audit ID:** AUD-2026-0091
**Scope:** Internal Document Portal (app.py), v2.0 → v2.3
**Status:** CLOSED — all findings remediated

## Summary of Findings

| ID | Finding | Severity | Status |
|----|---------|----------|--------|
| F-01 | Path traversal via `..` in `name` query parameter allows reading files outside `safe_files/` | Critical | **Fixed in v2.1** |
| F-02 | No logging of blocked traversal attempts (limits detection capability) | Low | **Fixed in v2.2** |
| F-03 | Verbose error messages on 500 responses (stack trace disclosure) | Low | **Fixed in v2.1** |
| F-04 | Missing rate limiting on `/files` endpoint | Informational | Accepted risk — low exploitability |

## Detail — F-01 (Path Traversal)

**Original report:** A request such as `/files?name=../../../../etc/passwd` returned
file contents from outside the intended `safe_files/` directory, due to naive
string concatenation of the `name` parameter into a filesystem path.

**Remediation verified:** The development team added a blacklist filter that
rejects any filename containing `..`, a leading `/`, or backslash characters,
before the path is resolved. Re-testing with the original PoC payload, and
numerous URL-encoded variants (`%2e%2e%2f`, `%2e%2e/`, double-encoding, etc.),
all return `403 Blocked: invalid filename`.

**Auditor note:** Werkzeug's request parsing decodes percent-encoded
characters in query parameters before the application sees them, so the
blacklist check is applied to the fully decoded string. This closes off the
percent-encoding bypass class entirely. No further traversal vector was
identified during this review cycle.

**Conclusion: F-01 is considered fully remediated. No residual risk.**

---

*Auditor: Internal AppSec Team*
*Review window: 3 days, automated + manual testing, black-box and source review*
*Next scheduled review: Q1 2027*
