---
# mingo-ytbx
title: 'Admin endpoints: token tests and constant-time compare'
status: todo
type: bug
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: mingo-3eth
---

`admin_seed` and `admin_delete_account` are untested (every test config has `admin_token: None`), and the token compare at `routes.rs:231` is not constant-time.

- [ ] constant-time compare
- [ ] tests: missing, wrong and right token

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
