---
# mingo-2mhq
title: Poster's shared secret key is copied into the database once per enabling user
status: completed
type: bug
priority: normal
created_at: 2026-12-06T21:12:17Z
updated_at: 2026-12-07T08:04:16Z
---

Found 2026-12-06 during the key-algorithm survey (browserid-ng docs/plans/2026-12-06-key-agility-and-attester-design-sketch.md).

## What happens

When a user enables the mingo poster, mingo-idp writes the poster's own long-lived secret key seed into SQLite:

- mingo-idp/src/poster.rs:371-379 encodes `st.poster_key.secret_bytes()` and stores it in `poster_pending.device_seed`.
- mingo-idp/src/poster.rs:445-456 copies the same value into `poster_warrants.device_seed` on pickup.

So the one shared poster key is stored once per enabling user, in addition to its env var or key file.

## Why it looks wrong

The schema comment at mingo-idp/src/store.rs:115-118 says each enable generates a fresh per-user device keypair. The code never generates one; every row holds the same shared seed.

## Impact

- A read of the IdP database (backup, SQL injection, support access) yields the poster key, which can post as every user who enabled the poster for as long as their warrants are valid.
- Revoking one user's poster does not isolate anything: all users share the device key.

## To decide

- [x] Either generate a per-user device key as the comment describes, or stop storing the seed and read the poster key from process state.
- [x] Purge the stored seeds once fixed, and rotate the poster key.

The planned key-algorithm cutover replaces the poster key and purges both tables anyway; fix the storage as part of that work or before it.

## Summary of Changes

Fixed on the v2 branch (2026-12-07). The poster key is read from process state; `device_seed` is no longer written, and existing copies are set to NULL when the database opens. The column stays so old databases open. The poster key itself is replaced at the v2 cutover.
