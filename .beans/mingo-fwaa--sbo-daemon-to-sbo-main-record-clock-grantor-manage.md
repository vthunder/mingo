---
# mingo-fwaa
title: sbo daemon to sbo main (record clock, grantor, managed agents); browserid-ng to 1919117
status: completed
type: task
created_at: 2026-12-12T22:28:24Z
updated_at: 2026-12-12T22:28:24Z
---

Found 2026-12-12 while checking what was not migrated for v2: browserid-pay (released today) reads the record's clock from the daemon's /v1/head and fails closed without it; production's daemon was pinned at sbo 7cf201d (Dec 7), before /v1/head (a5306e6), the grantor of a write (b0be560) and managed agents' chained writes (82e2b9e). sbo now pins browserid-ng 1919117, so mingo follows.

- [x] SBO_REV and sbo-core rev -> 82e2b9e
- [x] browserid-ng rev -> 1919117 (one browserid-core in the graph)
- [x] tests

## Summary of Changes

Pins bumped; stage, then promote daemon and mingo.
