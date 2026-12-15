---
# mingo-6nwy
title: add-policy-layer can retire an outgrown rule; admin delete-object
status: completed
type: task
created_at: 2026-12-15T21:52:08Z
updated_at: 2026-12-15T21:52:08Z
---

Ledger 506 still carried browserid-pay's old wide grant (create on /agreements/**), so anyone could write into another party's place in an agreement (browserid-pay-megy). The layer tool was append-only and could not take the wide grant back.

## Summary of Changes
- add-policy-layer: a layer may name `retire: { grants, restrictions }` by exact JSON; those come out, everything else must survive in order (the preservation proof now compares against the kept entries).
- New `mingo delete-object` (dry-run by default): the chain admin deletes one object, for junk a looser policy let in.
- signed_delete moved to seed.rs for both users.
- Applied 2026-12-15 on 506 (signed by the v2 sys key, through a local HTTP relay because the CLI cannot do the hobby host's TLS): retired `create /agreements/**` and the old proposal floor at `/agreements/*/`, added `create /agreements/*/$user/**` and the floor at `/agreements/*/*/`. Squat probe now refused; own-place write accepted.
