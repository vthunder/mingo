---
# mingo-cezh
title: Genesis builder made a batch the strict validator refuses
status: completed
type: bug
created_at: 2026-12-07T09:29:40Z
updated_at: 2026-12-07T09:29:40Z
---

Found 2026-12-07 on an sbo local chain. mingo_genesis wrote the root policy last and gave later sys writes no owner; the daemon (strict genesis, sbo-3q6x) refuses that order, and drops unowned writes. The cutover genesis would have failed.

## Summary of Changes

- Prefix order: evidence, domain, sys, root policy. Then ordinary sys writes with Owner: sys.
- Space config before the community policy (same reason as create_community.rs).
- Tests: the batch passes sbo_core::Genesis::validate_at with a synthetic attester; an ignored `rehearsal_files` test writes a genesis for a hand run on a local chain. Run that way: prefix accepted, trust objects and the community applied.

Still open: the checkpoint authority's name claim is refused on a domain-certified repo, and its checkpoints carry no owner (sbo-bu4o). create_community.rs builds unowned sys writes too; not verified against a current daemon.
