---
# mingo-pea3
title: 'Daemon to sbo 13dac18: a lapsed issuer proof can be renewed at submit'
status: completed
type: bug
created_at: 2026-12-15T20:17:12Z
updated_at: 2026-12-15T20:17:12Z
---

Managed agents' writes on 506 (Dulybound) failed attribution since browserid.me's /sys/dnssec proof lapsed 2026-12-14 17:04 UTC: the daemon's refresh was dropped with the refused write. Fixed in sbo 13dac18 (sbo-6tws).

## Summary of Changes

SBO_REV and the sbo-core pin to 13dac18 (sbo-core unchanged; daemon only).
