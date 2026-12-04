---
# mingo-8fm3
title: Test login with a real presentation
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: mingo-3eth
---

Integration tests put sessions straight into the store (`tests/device_cert_e2e.rs:84`), so `session_from_presentation`, `use_external` and `verify_external_presentation` (`mingo-idp/src/verify.rs`) are never exercised.

- [ ] wrong audience
- [ ] issuer not resolved via DNSSEC
- [ ] broker issuer claiming a foreign identity (per-identity issuer check)

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
