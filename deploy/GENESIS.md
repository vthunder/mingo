# Mingo genesis record — protocol v2 regenesis (2026-12-07)

**Canonical identity:** `avail:turing:506:4244059:sha256:6a16cccd43ededb38fdf0f9cb92a15abc06d71f46cf94b90d901b17866317e5b`

| Field | Value |
|---|---|
| Chain, app | `avail:turing`, app 506 |
| Genesis block | 4244059 (block hash `0xa2851cd4b69d08e1b036765c297964a2c9eff29cf9809b3282e07769ff7de533`) |
| Genesis hash | `sha256:6a16cccd43ededb38fdf0f9cb92a15abc06d71f46cf94b90d901b17866317e5b` |
| TurboDA submission | `f1fd0996-edc8-4e21-a5bf-096fc45cfac8` |
| Mode | domain-certified (`mingo.place`), evidence anchored by the attester |
| Domain key | the mingo IdP's issuer key (`MINGO_IDP_SECRET`) |
| sys key | new ML-DSA-44 key; backup `~/secure-backup/mingo-sys-v2.key`, keyring `~/secure-backup/v2-keyring` |
| Machine names | `sys-checkpointer`, `sys-node` (keys in the `sbo-daemon` app's settings) |
| Build inputs | `~/secure-backup/mingo-genesis-v2/` |

All earlier keys (Ed25519) and all earlier content are gone: protocol v2
replaces keys, it does not convert them. The daemon takes the anchor from
its settings (`SBO_GENESIS_BLOCK`, `SBO_GENESIS_HASH`; see
`deploy/sbo-daemon/entrypoint.sh`).

browserid-pay's policy layer and `/sys/contribution` were re-applied the
same day (blocks 4244068 and 4244070), signed by the new sys key.

## DNS record (`_sbo.mingo.place`)

```
_sbo.mingo.place.  IN  TXT  "v=sbo1 repo=sbo+raw://avail:turing:506@4244059/ genesis=sha256:6a16cccd43ededb38fdf0f9cb92a15abc06d71f46cf94b90d901b17866317e5b node=https://da.sandmill.org"
```

How it was built: browserid-ng
`docs/plans/2026-12-06-cutover-operator-instructions.md`, "Production
runbook". Everything below is the protocol v1 history.

---

# Historical — regenesis v6 (2026-09-18)

**v6 canonical identity:** `avail:turing:506:3899192:sha256:fb64dc3b5f869041db99546f93cf777671a6f473856e77b6676146590902f652`
(sys, domain and checkpointer keys UNCHANGED from v5 — admin identity and the
daemon's `[checkpoint]` key still work. TurboDA submission_id
`b2554fe5-5d04-4370-a2ec-aacdaa226707`, block hash
`0x2f1b78b5e6fa98f5b48f466aa9b643c4eb4231031184261d23f51d73a14aac54`.)

## v6 DNS record (`_sbo.mingo.place`) — to update

```
_sbo.mingo.place.  IN  TXT  "v=sbo1 repo=sbo+raw://avail:turing:506@3899192/ genesis=sha256:fb64dc3b5f869041db99546f93cf777671a6f473856e77b6676146590902f652 node=https://da.sandmill.org"
```

v6 also **retired the second database** that this node used to follow; its
seeding block and state are gone.

---

# Historical — regenesis v5 (2026-07-17)

**History:** v1 2026-06-28 @3545910 (`a3f28de0…`, after the original sys key was lost) → v2 @3567386 (`7c429116…`, added the /sys/checkpoints checkpointer grant + sys-checkpointer name; table below was not updated at the time) → v3 @3619219 (`3c614c5d…`, wipe of the rejected synthetic seed corpus, mingo-4rvr) → v4 @3622378 (`3c614c5d…`, SAME genesis wire re-anchored under the SBO global-(path,id)-uniqueness keying — sbo-qv95; the trie-key change (creator dropped) shifts every computed state root, so the chain is re-established from a fresh anchor on the new daemon) → **v5 @3623864** (`ca27c611…`, onto the policy-delegation model: the hub root policy gains a `govern` grant for admin (sbo P1 — authority to write policy objects, not implied by `*`), and each community policy gains a board-scoped `role:moderator:<id>` **delete** grant on spaces/** plus a reserved sys-key **delete** on the whole community subtree (hub takedown / community-removal); members get create+owner-update and **no govern**, closing the sbo-vos1 policy-capture vector. Requires the sbo P1 daemon (rev `4b28d8e`). Beans mingo-qjkf / sbo-orvt / sbo-vos1).

**v5 canonical identity:** `avail:turing:506:3623864:sha256:ca27c61143c18786fc9ffee4fee25b458e7881390601e2ab55e0d9df9dc585bc`
(sys/domain/checkpointer keys unchanged from v4; TurboDA submission_id `b5038838-ff4b-418c-b803-0a90aae7285d`, tx `04d08be0…`, extrinsic 2.)

## v5 DNS record (`_sbo.mingo.place`) — to update (app does not depend on it)

```
_sbo.mingo.place.  IN  TXT  "v=sbo1 repo=sbo+raw://avail:turing:506@3623864/ genesis=sha256:ca27c61143c18786fc9ffee4fee25b458e7881390601e2ab55e0d9df9dc585bc node=https://da.sandmill.org"
```

> **v4 record below is historical.** The daemon is configured directly (entrypoint.sh repos.json → `da.sandmill.org`), so discovery via this TXT record is not on the app's critical path; update it when convenient.

The live mingo.place SBO database, re-genesised on a new (backed-up) sys key after the
original was lost. Reuses **Avail turing app 506**; the old pre-genesis chain remains on
app 506 *below* block B and is invisible to the re-seeded daemon.

## Canonical identity

```
avail:turing:506:3622378:sha256:3c614c5d7d541024242662d8ec250a4ad4377a7c950999ec8829b0c18421f8f5
```
(`{chain}:{appId}:{firstBlock}:{genesisHash}` — see the SBO URI/Genesis specs.)

| Field | Value |
|-------|-------|
| Chain | `avail:turing` (Avail turing testnet) |
| App ID | `506` |
| **Genesis block (B)** | **3622378** |
| **Genesis hash** | `sha256:3c614c5d7d541024242662d8ec250a4ad4377a7c950999ec8829b0c18421f8f5` |
| Domain | `mingo.place` |
| Pinned broker | `browserid.me` (fallback attribution broker; primary `@mingo.place` via the domain object + `_browserid.mingo.place`) |
| sys pubkey | `ed25519:564aafe4694de311c85f8faed52b2943336678018f9e1ddd2594c107c5ccf4bd` |
| domain pubkey | `ed25519:8ef0381e356a7f10e48ab8be637862586e8c8088f39b7c672a16cbb2f0503ad2` |
| Daemon seed head (C) | `3622377` (finalized tip at submission; sync starts at C+1 and picks up genesis at B) |
| TurboDA submission_id | `248c8ef0-26a4-498b-90ce-63246cd56f39` |
| Genesis wire | `genesis.wire` (10009 bytes, committed alongside this file) |

## Key backups (DO NOT LOSE — the reason for this re-genesis)

- sys key   → `~/secure-backup/mingo-sys.key`
- domain key → `~/secure-backup/mingo-domain.key`

Both exported via `sbo key export … --output …` (mode 600). The sys pubkey is the admin
identity; the domain pubkey is the `mingo.place` root-of-trust.

## DNS record (`_sbo.mingo.place`)

```
_sbo.mingo.place.  IN  TXT  "v=sbo1 repo=sbo+raw://avail:turing:506@3622378/ genesis=sha256:3c614c5d7d541024242662d8ec250a4ad4377a7c950999ec8829b0c18421f8f5 node=https://da.sandmill.org"
```
`@3545910` is the genesis anchor (database-level, inherited by all paths); `genesis=` is the
identity hash; `node=` is the `/v1/*` data RPC. No `h=` — identity is on-chain. Requires the
sbo build at pin `cc207f8` (URI/DNS dialect).

## Post-genesis: DNSSEC evidence (REQUIRED for @mingo.place writes)

The genesis establishes `/sys/trust/brokers` and `/sys/domains/mingo.place` but **not**
`/sys/dnssec/mingo.place`. Primary-domain (`@mingo.place`) writes carry an `Auth-Cert`
with no inline evidence, so the daemon resolves the DNSSEC proof from the conventional
on-chain `/sys/dnssec/<issuer>` object (`validate.rs::resolve_evidence`). Without it,
email-rooted writes fail L2 attribution ("email-rooted but signer carries no valid
attribution"). Established post-genesis on 2026-06-29 at block **3546123**:

```
sbo domain evidence mingo.place --key sys --out dnssec.wire   # captures RFC 9102 proof of _browserid.mingo.place
sbo debug da submit --file dnssec.wire --turbo                # → /sys/dnssec/mingo.place (dnssec.v1, sys-signed)
```

> **Operational caveat — expiry.** The DNSSEC proof carries RRSig validity windows
> (days–weeks). A write's attribution window is the intersection of the cert window and
> the proof window, so `/sys/dnssec/mingo.place` must be **re-captured and re-submitted
> periodically** (re-run the two commands) before the RRSigs expire, or `@mingo.place`
> writes will start failing again. Worth automating (cron). **Follow-up:** have
> `mingo_genesis` emit `/sys/dnssec/<domain>` (or the runbook include this step) so a
> fresh genesis is write-ready out of the box.

## ⚠ Before any regenesis: check who else is on this chain

This is a **shared base chain**. Other repositories keep objects here under a
root policy this sys key governs, and their grants are **not** in
`mingo-app/src/genesis.rs` — so a regenesis destroys both their data and their
policy layer, and neither comes back on its own.

**Before regenesising, check which other repositories follow this chain and
work through their own runbooks.** Start from the databases this deploy
follows (`deploy/sbo-daemon/entrypoint.sh`) and from `roles.admin` in the live
root policy; each dependent repo documents what it needs re-applied.

Re-applying a dependent layer needs **this** repo's sys key: the root policy
grants `govern` only to the admin key, so a dependent application cannot install
its own grants. Use `mingo add-policy-layer` with the fragment that repo's
tooling emits — it merges rather than replaces, which is the only safe shape
when the root policy is a single shared object.

Note also that this sys key is effectively the **chain's** admin key rather than
mingo's alone; `roles.admin` carries a human identity too. Guard and back it up
on that basis.

## Reproduce / recover

```
sbo key import sys          ~/secure-backup/mingo-sys.key     # restore keys first
sbo key import mingo-domain ~/secure-backup/mingo-domain.key
mingo genesis --domain mingo.place --broker browserid.me --key sys --domain-key mingo-domain --out genesis.wire
# genesis.wire must hash to a3f28de0…; re-seed a daemon at head=3545906 to rebuild from B.
```

## Post-genesis policy update (v4, 2026-07-16)
The three community root policies were updated in place (sys-signed) to split the space grant into `member: create` + `owner: update` (was `member: post`), closing a same-slot overwrite vector exposed by global (path,id) uniqueness — sbo-qv95. Submission ids: cooks 6a0d7587, woodworking cf8ea037, homelab af09c969. `mingo-app/src/genesis.rs::community_policy_open` carries the same split, so a future re-genesis is born with it (the committed genesis.wire @3c614c5d predates the split and matches the live anchor; do not rebuild it).

## Machine names (protocol v2 genesis)

Every write names an owner, so the two keys the daemon writes with need names
on the chain. `mingo genesis` puts both in the setup batch, each certified by
the domain key (`mingo_app::genesis::machine_name`):

| Name | Key file written | Daemon config | Dokku var | Writes |
|---|---|---|---|---|
| `sys-checkpointer` | `checkpoint-key.json` | `[checkpoint] key_file` | `SBO_CHECKPOINT_KEY` | `/sys/checkpoints/**` |
| `sys-node` | `node-key.json` | `[node] key_file` | `SBO_NODE_KEY` | `/sys/dnssec/<issuer>` refreshes |

Without `sys-node` no email-rooted write lands: the daemon cannot post the
issuer evidence ahead of it. A bare key cannot claim a name here (a name
stands for `<name>@mingo.place`); only the domain key can give one.

Rehearse the genesis on an sbo local chain first (sbo `docs/local-chain.md`;
the ignored test `rehearsal_files` writes a provable one).
