# Changes

## 0.3.0 — 2026-11-27

- Recognize explicitly expected initial document-429 flows only after the final expected outcome.
- Keep challenged assets, unexpected authentication successes and unresolved challenges failing.
- Add exact reviewed embedded-frame paths without expanding top-level/crawl permissions.
- Parse octet-stream JSON before downgrading MIME-only findings to warnings.
- Retain automatic favicon ORB failures as warnings without inventing an HTTP status.
- Add a focused review configuration and additional browser acceptance cases.
- Keep unresolved application failures and denied external operations visible.


## 0.2.0 — 2026-11-27

- Separate `resource_origins` from document/crawl `allowed_origins`.
- Permit reviewed external CSS/JS/font/search dependencies without granting
  crawl access; keep external document redirects and non-read-only methods blocked.
- Reconcile Chromium's credential transport error only with an explicit expected,
  observed HTTP 401 on the same document. Keep raw errors for evidence.
- Retain automatic favicon 404s and source-less image placeholders as warnings.
  Unexpected CSS/JS errors and explicit required resources still fail.
- Display warning details in HTML and a warning count in JSON summaries.
- Document static-asset policy debugging and coverage limitations.
- Add origin separation, external redirect, warning and auth regression coverage.

No production Anubis policy, Apache configuration, rate limit, authentication
setting or installed service is changed by this update.

## Repository preparation

- Use reserved-domain configuration templates; keep local configurations ignored.
- Omit production-specific server helpers and operational notes.
- Add usage, configuration, validation and Windows scheduling documentation.
- Add Linux/Windows Rust CI and Linux loopback browser acceptance jobs.
