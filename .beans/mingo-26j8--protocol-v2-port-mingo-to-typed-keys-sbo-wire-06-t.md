---
# mingo-26j8
title: 'Protocol v2: port mingo to typed keys, sbo wire 0.6, the attester (branch v2)'
status: in-progress
type: feature
priority: normal
created_at: 2026-12-07T00:29:25Z
updated_at: 2026-12-07T00:38:55Z
---

Build plan stage 4 (browserid-ng docs/plans/2026-12-06-key-agility-build-plan.md). Local branch v2; path dependencies on ../browserid-ng and ../sbo (both on their v2 branches) until those are pushed and can be pinned by rev.

- [x] Dependencies on v2 crates; workspace compiles
- [x] Own-code changes (keys, signatures, evidence, record format)
- [x] Tests pass (70, offline DNS)
- [x] mingo-web: typed keys; client-side evidence refresh removed (code only: not run in a browser yet)
- [x] Genesis tooling: pins /sys/trust/dnssec-bar and /sys/trust/attester (--attester-key)
- [ ] New genesis.wire and deploy/GENESIS.md (needs the attester key and cutover)
- [ ] mingo-2mhq (poster key stored per user)
- [ ] Dockerfile / deploy workflow / SBO_REV pin (needs pushed revs)

## State 2026-12-07

Done on local branch v2 (unpushed):

- Path deps on ../browserid-ng and ../sbo. mingo-idp also depends on browserid-rp now.
- mingo-idp verifies inbound presentations with browserid_rp::Verifier::verify_dnssec (the shared conformant path, status checks fail-closed) instead of its own copy.
- Public keys on the wire are typed key strings everywhere ({algorithm, publicKey} objects are gone): /device_cert, /agent_device_cert, /admin/provision, device-authorize.html.
- The support document serves `keys` and optional `contact` (MINGO_IDP_CONTACT). The IdP logs the v=browserid2 record to publish.
- Client-side /sys/dnssec refresh removed from mingo-app, the poster and mingo-web: the daemon has done it at submit since sbo dropped /v1/dnssec. bin/dnssec-refresh deleted.
- Key files are mldsa44:<hex seed>; an ed25519: file is refused with a clear error. --admin takes typed keys only.

Not done:

- mingo-web has not been run in a browser against a v2 stack (rehearsal, stage 5).
- mingo-idp has one issuer key: no overlap or key statement on rotation, so a rotation means a 72-hour attester denial. Needs the broker’s overlap logic.
- seed.rs provision_external still calls the broker’s /wsapi/admin/cert_key, which no longer exists on browserid-ng main either (pre-existing).
- Key display in mingo-web shows the first 16 characters, which for an RSA key is all algorithm name.
