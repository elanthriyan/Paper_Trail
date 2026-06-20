# Access Control Review — Object Store APIs

**Review ID:** AUD-2026-0142
**Scope:** `/api/objects/<id>` (primary API)
**Status:** APPROVED — no findings

## Summary

The primary object API was reviewed for broken object-level
authorization (BOLA/IDOR). Testing confirmed:

- Tokens are validated against the active session list on every request.
- Revoked tokens are correctly rejected (`401`), including tokens
  rotated out during a credential-rotation event in the last quarter.
- Ownership is enforced server-side — a token can only retrieve
  objects owned by the authenticated user.
- Objects marked `restricted` are never returned by this API,
  regardless of caller, pending a future fine-grained authorization
  model.

**Conclusion:** No path was found for a user to access another user's
objects, or to access restricted objects, via the primary API.

## Note on the legacy reporting service

`/api/reports/<id>` predates the current object store and is used by
exactly one remaining internal dashboard. It is **out of scope** for
this review cycle — it's scheduled for deprecation once the dashboard
migrates to the primary API (target: next quarter). It was last
reviewed two rotation cycles ago, before the `restricted` object type
existed and before the current token-revocation process was introduced.

Engineering has confirmed the legacy service "should" still respect
department-level scoping from the old model, but a full review was
deprioritized given its planned retirement.

---
*Reviewer: Internal AppSec Team*
*Next scheduled review of primary API: Q1 2027*
*Legacy reporting service: review deferred pending deprecation*
