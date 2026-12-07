//! Mingo community builders and the aggregated Mingo genesis batch.
//!
//! These compose the generic SBO genesis primitives (`sbo_core::presets`,
//! `sbo_core::jwt`) into Mingo's specific on-chain layout: a domain-certified
//! `sys`, a pinned broker, a set of starter communities (each a `community.v1`
//! descriptor + an open community-scoped `policy.v2` + a `spaces/general`
//! collection config), and the hub root policy. Nothing here is part of SBO
//! itself — it is the Mingo application's genesis.

use sbo_core::crypto::{ContentHash, Signature, SigningKey};
use sbo_core::message::{Action, Id, Message, ObjectType, Path};
use sbo_core::presets::{collection_config, set_trust_brokers, signed_object};
use sbo_core::wire;

/// Build a `community.v1` descriptor at `/communities/<community_id>/` with
/// `ID: community` (the aggregated layout — Community Spec §Granularity). The
/// descriptor carries no logic; membership/roles/bans are attestations and
/// access control is policy. `policy` points at the community's policy object;
/// `issuer` is the authoritative attestation issuer.
#[allow(clippy::too_many_arguments)]
pub fn community(
    signing_key: &SigningKey,
    community_id: &str,
    name: &str,
    issuer: &str,
    policy: &str,
    description: Option<&str>,
    open: bool,
    created_at: Option<i64>,
) -> Vec<u8> {
    let path = format!("/communities/{community_id}/");
    let payload = serde_json::to_vec(&serde_json::json!({
        "name": name,
        "issuer": issuer,
        "policy": policy,
        "description": description,
        "open": open,
        "created_at": created_at,
    }))
    .expect("community.v1 payload serialization");
    signed_object(
        signing_key,
        &path,
        "community",
        "community.v1",
        "application/json",
        payload,
        None,
        None,
        None,
    )
}

/// Build a closed-membership `policy.v2` for a community, stored at the community
/// **root** `/communities/<community_id>/` with `ID: root`.
///
/// It lives at the community root (not a `policies/` sibling) so the daemon's
/// ancestor-walk `resolve_policy` finds it for every write under the community —
/// `spaces/**`, `members/**`, etc. — without any engine change. The descriptor
/// (`ID: community`) and this policy (`ID: root`) share the prefix but are
/// distinct `(path, id)` objects; policy indexing keys on the prefix alone.
///
/// The `member` role is anyone holding an in-force `membership` attestation from
/// `issuer`; members may post anywhere under the community's `spaces/**`; a `ban`
/// by `issuer` excludes them via `not_attested` (Policy Spec §Attestation-Defined
/// Roles, mirrored by the worked example in `l2_authorization.rs`).
pub fn community_policy(signing_key: &SigningKey, community_id: &str, issuer: &str) -> Vec<u8> {
    let path = format!("/communities/{community_id}/");
    let spaces = format!("/communities/{community_id}/spaces/**");
    let payload = serde_json::to_vec(&serde_json::json!({
        "roles": { "member": [{ "attested": { "type": "membership", "by": issuer } }] },
        "grants": [
            { "to": { "role": "member" }, "can": ["post"], "on": spaces }
        ],
        "restrictions": [
            { "on": spaces, "require": { "not_attested": { "type": "ban", "by": issuer } } }
        ],
    }))
    .expect("policy.v2 payload serialization");
    signed_object(
        signing_key,
        &path,
        "root",
        "policy.v2",
        "application/json",
        payload,
        None,
        None,
        None,
    )
}

/// Like [`community_policy`], but **open** and **community-scoped**: the `member`
/// role accepts a `membership:<community_id>` attestation from ANY issuer —
/// including the subject's own self-attestation (the `by` field is omitted, which
/// the policy engine treats as "any issuer"). This is the "anyone can join by
/// self-issuing a membership" model for `open: true` communities, but a
/// membership in one community does NOT authorize posting in another: the
/// attestation `type` carries the community id, and the matcher filters on `type`
/// (no engine change needed — the same mechanism `role:moderator` uses). Bans are
/// still gated on the community `issuer` so moderation stays with the authority.
pub fn community_policy_open(
    signing_key: &SigningKey,
    community_id: &str,
    issuer: &str,
) -> Vec<u8> {
    let path = format!("/communities/{community_id}/");
    let spaces = format!("/communities/{community_id}/spaces/**");
    let subtree = format!("/communities/{community_id}/**");
    let membership_type = format!("membership:{community_id}");
    // A board-scoped moderator: the in-force subject of a `role:moderator:<id>`
    // attestation issued BY the community issuer (only the authority may appoint
    // moderators — unlike membership, which is self-issuable for open join).
    let moderator_type = format!("role:moderator:{community_id}");
    // The sys/admin key, for the hub's reserved takedown grant. This community
    // policy SHADOWS the hub root for its subtree (nearest-policy-wins), so the
    // root's admin `delete` does NOT reach in — the takedown authority must be
    // restated here. Managed communities are sys-written, so sys keeps it; a
    // future user-created (delegated/pinned) board would carry it as a mandated
    // reserved grant (P3).
    let sys_pubkey = signing_key.public_key().to_string();
    let payload = serde_json::to_vec(&serde_json::json!({
        "roles": {
            "member": [{ "attested": { "type": membership_type } }],
            "moderator": [{ "attested": { "type": moderator_type, "by": issuer } }]
        },
        // Members may CREATE content; only the object's OWNER may UPDATE it.
        // Under global (path,id) uniqueness a space slot is shared across
        // authors, so a broad `post` (=create+update) grant would let any member
        // overwrite another member's post/comment/reaction. Splitting create
        // (members) from update (owner) closes that while keeping self-edits and
        // vote-toggles working for the author (sbo-qv95 follow-up).
        //
        // Moderators may DELETE others' content in this board (mingo-n268);
        // authors already delete their own via the owner fast-path (mingo-3go6).
        // sys holds a reserved DELETE on the whole subtree — the hub takedown /
        // community-removal lever (illegal content, force-compliance). Members
        // are NOT granted `govern`, so they cannot install a shadowing policy
        // (P1 closes the sbo-vos1 capture vector).
        "grants": [
            { "to": { "role": "member" }, "can": ["create"], "on": spaces },
            { "to": "owner", "can": ["update"], "on": spaces },
            { "to": { "role": "moderator" }, "can": ["delete"], "on": spaces },
            { "to": { "key": sys_pubkey }, "can": ["delete"], "on": subtree }
        ],
        "restrictions": [
            { "on": spaces, "require": { "not_attested": { "type": "ban", "by": issuer } } }
        ],
    }))
    .expect("policy.v2 payload serialization");
    signed_object(
        signing_key,
        &path,
        "root",
        "policy.v2",
        "application/json",
        payload,
        None,
        None,
        None,
    )
}

/// Re-issue a sys-signed message with `Owner: sys`. Past the genesis prefix
/// the ordinary rules apply, and a write that names no owner is unattributed
/// and dropped (there is no signer-key fallback).
fn owned_by_sys(sys_signing_key: &SigningKey, wire_bytes: &[u8]) -> Vec<u8> {
    let mut msg = wire::parse(wire_bytes).expect("a message this module built");
    msg.owner = Some(Id::new("sys").unwrap());
    msg.sign(sys_signing_key);
    wire::serialize(&msg)
}

/// A machine key's name record: `/sys/names/<name>`, posted by the machine
/// key, carrying an identity the domain key certified as `<name>@<domain>`.
///
/// On a domain-certified repository a bare key cannot claim a name (the name
/// stands for `<name>@<domain>`); the domain key's certificate is how the
/// operator gives one to a node or the checkpoint authority (SBO Genesis
/// Specification, Setting up a repository). Every write names an owner, so a
/// machine with no name cannot write at all.
pub fn machine_name(domain_signing_key: &SigningKey, domain_name: &str, name: &str, machine_key: &SigningKey) -> Vec<u8> {
    let token = sbo_core::jwt::create_domain_certified_identity(
        domain_signing_key,
        domain_name,
        &format!("{name}@{domain_name}"),
        &machine_key.public_key(),
        None,
    )
    .expect("machine identity JWT creation should not fail");
    signed_object(machine_key, "/sys/names/", name, "identity.v1", "application/jwt", token.into_bytes(), None, None, None)
}

/// A starter community in the Mingo aggregated genesis.
pub struct MingoCommunity<'a> {
    /// URL-safe community id (the `/communities/<id>/` segment), e.g. `cooks`.
    pub id: &'a str,
    /// Human-readable name, e.g. `Cooks`.
    pub name: &'a str,
    /// Short description.
    pub description: &'a str,
    /// The authoritative attestation issuer for this community (an email/name).
    pub issuer: &'a str,
}

/// Build the **Mingo aggregated genesis** as one atomic batch (Community Spec
/// §Granularity — several communities in one repository, one genesis, one root
/// policy).
///
/// The first four messages are the genesis prefix, in the order the Genesis
/// Specification fixes; the daemon refuses any other:
///
/// 1. the domain's DNSSEC evidence (`/sys/dnssec/<domain>`)
/// 2. domain object (`/sys/domains/<domain>`, self-signed by the domain key)
/// 3. domain-certified `sys` identity (`/sys/names/sys`)
/// 4. the **hub root policy** (`/sys/policies/root`)
///
/// The rest are ordinary writes, judged by that policy:
///
/// 5. the checkpoint authority's name (certified by the domain key, see
///    [`machine_name`]), the pinned broker list and the DNSSEC anchors
///    (`/sys/trust/*`)
/// 6. per community: `community.v1`, a `collection.v1` for
///    `spaces/general/_config`, then the community's `policy.v2`
///
/// The hub root policy is the repo-wide fallback (name claims, each user's own
/// namespace). Each community's policy lives at its **root**
/// (`/communities/<id>/`, `ID: root`), so the daemon's ancestor-walk
/// `resolve_policy` resolves it for every write under that community — the
/// per-community scoped `membership`/`ban` rules enforce without any engine
/// change, and each `community.v1`'s `policy` pointer names that same object.
/// All signing for sys-owned objects uses `sys_signing_key`.
#[allow(clippy::too_many_arguments)]
pub fn mingo_genesis(
    domain_signing_key: &SigningKey,
    sys_signing_key: &SigningKey,
    checkpoint_signing_key: &SigningKey,
    domain_name: &str,
    broker: &str,
    communities: &[MingoCommunity<'_>],
    created_at: Option<i64>,
    // Self-certifying Mode B (Identity Spec §Domain Objects, Rule 4): the
    // `_browserid.<domain>` DNSSEC chain. When present, the domain key SHOULD be the
    // `_browserid` provider key, and this proof is seeded at /sys/dnssec/<domain>
    // BEFORE the domain object, which references it via `Auth-Evidence: ref:`. `None`
    // → plain Mode B (standalone domain key, no self-cert).
    domain_dnssec_evidence: Option<&[u8]>,
    // The attester keys pinned at /sys/trust/attester (protocol v2). With none,
    // no attester is pinned and only real chains at the bar attribute writes;
    // today that means no email-rooted write would attribute.
    attester_keys: &[browserid_core::PublicKey],
) -> Vec<u8> {
    let domain_public_key = domain_signing_key.public_key();
    let sys_public_key = sys_signing_key.public_key();

    let mut batch = Vec::new();

    // 0. (Self-certifying Mode B) Seed the domain's DNSSEC proof BEFORE the domain
    // object so domain.v1 validation finds it. The dnssec.v2 payload is the
    // _browserid.<domain> chain; it self-authenticates against the pinned root KSK,
    // so any signer may post it (we use the domain key).
    if let Some(evidence) = domain_dnssec_evidence {
        let ev_hash = ContentHash::sha256(evidence);
        let mut ev_msg = Message {
            action: Action::Post,
            path: Path::parse("/sys/dnssec/").unwrap(),
            id: Id::new(domain_name).unwrap(),
            object_type: ObjectType::Object,
            signing_key: domain_public_key.clone(),
            signature: Signature::unsigned(),
            content_type: Some("application/json".to_string()),
            content_hash: Some(ev_hash),
            payload: Some(evidence.to_vec()),
            owner: None,
            creator: None,
            content_encoding: None,
            content_schema: Some("dnssec.v2".to_string()),
            policy_ref: None,
            related: None,
            hlc: None,
            prev: None,
            auth_cert: None,
            auth_evidence: None,
            auth_warrant: None, extra_headers: Vec::new(),
        };
        ev_msg.sign(domain_signing_key);
        batch.extend(wire::serialize(&ev_msg));
    }

    // 1. Domain object (self-signed by the domain key). When self-certifying, it
    // references its DNSSEC proof via Auth-Evidence: ref:/sys/dnssec/<domain>.
    let domain_auth_evidence =
        domain_dnssec_evidence.map(|_| format!("ref:/sys/dnssec/{domain_name}"));
    let domain_jwt = sbo_core::jwt::create_domain(domain_signing_key, domain_name)
        .expect("domain JWT creation should not fail");
    let domain_bytes = domain_jwt.as_bytes().to_vec();
    let domain_hash = ContentHash::sha256(&domain_bytes);
    let mut domain_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/domains/").unwrap(),
        id: Id::new(domain_name).unwrap(),
        object_type: ObjectType::Object,
        signing_key: domain_public_key,
        signature: Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(domain_hash),
        payload: Some(domain_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("domain.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: domain_auth_evidence,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    domain_msg.sign(domain_signing_key);
    batch.extend(wire::serialize(&domain_msg));

    // 2. Domain-certified sys identity.
    let sys_email = format!("sys@{}", domain_name);
    let sys_jwt = sbo_core::jwt::create_domain_certified_identity(
        domain_signing_key,
        domain_name,
        &sys_email,
        &sys_public_key,
        None,
    )
    .expect("sys JWT creation should not fail");
    let sys_bytes = sys_jwt.as_bytes().to_vec();
    let sys_hash = ContentHash::sha256(&sys_bytes);
    let mut sys_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/names/").unwrap(),
        id: Id::new("sys").unwrap(),
        object_type: ObjectType::Object,
        signing_key: sys_public_key.clone(),
        signature: Signature::unsigned(),
        content_type: Some("application/jwt".to_string()),
        content_hash: Some(sys_hash),
        payload: Some(sys_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("identity.v1".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    sys_msg.sign(sys_signing_key);
    batch.extend(wire::serialize(&sys_msg));

    // 3. Hub root policy. It closes the genesis prefix: the Genesis
    // Specification fixes the order (evidence, domain, sys, root policy) and
    // the daemon refuses any other. Everything after it is an ordinary write
    // by sys, admitted by this policy's admin grant.
    // The self-authorizing /sys/dnssec/** grant+restriction are the shared sbo
    // fragment, kept in lockstep with the daemon's `dnssec_proof` predicate.
    let (dnssec_grant, dnssec_restriction) = sbo_core::presets::dnssec_self_auth_policy_entries();
    // Match the checkpoint authority by its PUBLIC KEY, not a name. Policy actors
    // for name-claimed identities canonicalize to `name@domain` (validate.rs
    // resolve_creator), so a bare-name grant `to:"checkpointer"` never matches the
    // `checkpointer@mingo.place` signer. Keying by the fixed pubkey is a clean
    // pubkey compare (evaluate.rs Identity::Key) that sidesteps name resolution
    // entirely — the right match for a machine authority whose key is set here.
    let checkpoint_pubkey = checkpoint_signing_key.public_key().to_string();
    // Match `admin` by the sys PUBLIC KEY, not the bare name "sys". A bare-name
    // member canonicalizes to `sys@mingo.place`, which the IdP could also attribute
    // to a browserid cert — so a name-form admin role is reachable by anyone the IdP
    // issues `sys@mingo.place` to (privilege escalation, mingo-d7bi). Keying by the
    // genesis sys key (evaluate.rs Identity::Key, a direct-signature pubkey compare)
    // makes admin authority depend ONLY on holding the sys key, never on IdP issuance.
    let sys_pubkey = sys_public_key.to_string();
    let policy_payload = serde_json::json!({
        // `admin` is the sys identity (matched by key). SBO has no superuser; sys-level
        // authority to relocate/remove any object (e.g. moderation, layout migrations)
        // is this explicit, auditable grant — every admin action is a signed, replayable
        // on-chain message. Deny rules still override it.
        "roles": { "admin": [{ "key": sys_pubkey }] },
        "grants": [
            { "to": "*", "can": ["create"], "on": "/sys/names/" },
            { "to": "owner", "can": ["update", "delete"], "on": "/sys/names/" },
            { "to": "owner", "can": ["*"], "on": "/u/$owner/**" },
            // Self-authorizing DNSSEC proof refresh (shared sbo fragment): ANY
            // signer may (re)write /sys/dnssec/<domain> because the paired
            // restriction forces the payload to be a valid RFC 9102 proof for
            // that domain. Lets clients keep attribution evidence fresh on their
            // own writes with no privileged refresher. Reused from sbo so the
            // grant/restriction stay in lockstep with the daemon's predicate.
            dnssec_grant,
            // The dedicated checkpoint authority may CREATE (write-once, never
            // update) checkpoint objects. Least privilege: this is the ONLY thing
            // it can do — it is not `admin`.
            { "to": { "key": checkpoint_pubkey }, "can": ["create"], "on": "/sys/checkpoints/**" },
            // `govern` is the authority to install/replace/delete governing
            // policy objects (SBO policy-delegation model, P1). It is deliberately
            // NOT covered by `*`/`post`, so it must be granted by name — admin
            // (the sys key) holds it on /**, which is what lets sys write the hub
            // root policy and every community policy (each community policy is
            // governed by its PARENT, i.e. this root policy). Members never get it.
            { "to": { "role": "admin" }, "can": ["post", "transfer", "delete", "govern"], "on": "/**" }
        ],
        "restrictions": [
            { "on": "/communities/*/spaces/**", "require": { "not_attested": { "type": "ban" } } },
            dnssec_restriction
        ]
    });
    let policy_bytes = serde_json::to_vec(&policy_payload).unwrap();
    let policy_hash = ContentHash::sha256(&policy_bytes);
    let mut policy_msg = Message {
        action: Action::Post,
        path: Path::parse("/sys/policies/").unwrap(),
        id: Id::new("root").unwrap(),
        object_type: ObjectType::Object,
        signing_key: sys_public_key,
        signature: Signature::unsigned(),
        content_type: Some("application/json".to_string()),
        content_hash: Some(policy_hash),
        payload: Some(policy_bytes),
        owner: None,
        creator: None,
        content_encoding: None,
        content_schema: Some("policy.v2".to_string()),
        policy_ref: None,
        related: None,
        hlc: None,
        prev: None,
        auth_cert: None,
        auth_evidence: None,
        auth_warrant: None, extra_headers: Vec::new(),
    };
    policy_msg.sign(sys_signing_key);
    batch.extend(wire::serialize(&policy_msg));

    // 2b. The checkpoint authority's name (`/sys/names/sys-checkpointer`),
    // under the reserved `sys-` namespace (the IdP refuses to issue `sys-*`
    // handles, so it can never be impersonated via the email onramp). The
    // root policy grants its key `create` (only, never `update` — checkpoints
    // are write-once) on `/sys/checkpoints/**`, so the daemon publishes
    // `checkpoint.v1` roots with this dedicated key and never holds the `sys`
    // key (State Commitment §Checkpoint authority).
    batch.extend(machine_name(domain_signing_key, domain_name, "sys-checkpointer", checkpoint_signing_key));

    // 4. Pinned broker list (on-chain attribution trust anchor).
    batch.extend(set_trust_brokers(sys_signing_key, &[broker]));

    // 4b. The DNSSEC anchors of protocol v2: the algorithm bar a real chain
    // must meet, and the attester keys accepted below it. Both in force from
    // the start of the repository.
    batch.extend(sbo_core::presets::set_trust_dnssec_bar(
        sys_signing_key,
        sbo_core::attribution::PROTOCOL_BAR,
        0,
    ));
    if !attester_keys.is_empty() {
        batch.extend(
            sbo_core::presets::set_trust_attester(sys_signing_key, attester_keys, 0)
                .expect("attester keys are mldsa44"),
        );
    }

    // 5. Per community: descriptor, the general space's collection config,
    // then the community policy. The policy goes LAST: once it exists it
    // governs `spaces/**` and grants `create` there to members only, so a
    // space config written after it is refused (create_community.rs has the
    // same order for the same reason).
    for c in communities {
        // The descriptor's policy pointer names the same object the daemon's
        // ancestor-walk resolves: the community-root policy (ID: root).
        let policy_path = format!("/communities/{}/", c.id);
        batch.extend(owned_by_sys(
            sys_signing_key,
            &community(sys_signing_key, c.id, c.name, c.issuer, &policy_path, Some(c.description), true, created_at),
        ));
        let general = format!("/communities/{}/spaces/general/", c.id);
        batch.extend(owned_by_sys(
            sys_signing_key,
            &collection_config(sys_signing_key, &general, true, Some(5), Some(24 * 60 * 60), Some("post.v1")),
        ));
        batch.extend(owned_by_sys(sys_signing_key, &community_policy_open(sys_signing_key, c.id, c.issuer)));
    }

    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a builder's wire bytes, then verify signature + schema acceptance.
    fn parse_verified(wire_bytes: &[u8]) -> Message {
        let msg = wire::parse(wire_bytes).expect("serialized message should parse");
        sbo_core::message::verify_message(&msg).expect("signature should verify");
        sbo_core::schema::validate_schema(&msg)
            .expect("payload should validate against its schema");
        msg
    }

    #[test]
    fn community_builder_roundtrips_and_validates() {
        let key = SigningKey::generate();
        let msg = parse_verified(&community(
            &key,
            "cooks",
            "Cooks",
            "cooks@mingo.place",
            "/communities/cooks/policies/root",
            Some("Home cooks."),
            true,
            Some(1_700_000_000),
        ));
        assert_eq!(msg.path.to_string(), "/communities/cooks/");
        assert_eq!(msg.id.as_str(), "community");
        assert_eq!(msg.content_schema.as_deref(), Some("community.v1"));
        let c = crate::community::parse_community(msg.payload.as_ref().unwrap()).unwrap();
        assert_eq!(c.issuer, "cooks@mingo.place");
        assert_eq!(c.open, Some(true));
    }

    #[test]
    fn community_policy_builder_validates_and_parses_as_policy() {
        let key = SigningKey::generate();
        let msg = parse_verified(&community_policy(&key, "cooks", "cooks@mingo.place"));
        // Stored at the community ROOT so the ancestor-walk resolver finds it.
        assert_eq!(msg.path.to_string(), "/communities/cooks/");
        assert_eq!(msg.id.as_str(), "root");
        let _policy: sbo_core::policy::Policy =
            serde_json::from_slice(msg.payload.as_ref().unwrap()).expect("parses as policy.v2");
    }

    #[test]
    fn root_policy_grants_admin_role_transfer_and_delete() {
        let domain_key = SigningKey::generate();
        let sys_key = SigningKey::generate();
        let ckpt_key = SigningKey::generate();
        let batch = mingo_genesis(
            &domain_key,
            &sys_key,
            &ckpt_key,
            "mingo.place",
            "id.mingo.place",
            &[],
            Some(1_700_000_000),
            None,
            &[],
        );
        let msgs = wire::parse_batch(&batch).expect("batch parses");
        let policy_msg = msgs
            .iter()
            .find(|m| m.path.to_string() == "/sys/policies/" && m.id.as_str() == "root")
            .expect("root policy present");
        // It is a valid policy.v2 document.
        let _typed: sbo_core::policy::Policy =
            serde_json::from_slice(policy_msg.payload.as_ref().unwrap())
                .expect("parses as policy.v2");
        // The admin role is the sys identity, granted transfer+delete over /**.
        let v: serde_json::Value =
            serde_json::from_slice(policy_msg.payload.as_ref().unwrap()).unwrap();
        // admin is matched by the sys public KEY (not the bare name), so IdP-issued
        // sys@<domain> emails can't reach admin (mingo-d7bi).
        assert!(
            v["roles"]["admin"][0]["key"]
                .as_str()
                .unwrap()
                .starts_with("mldsa44:"),
            "admin role member must be key-form"
        );
        let admin_grant = v["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| {
                g["to"]["role"] == serde_json::json!("admin") && g["on"] == serde_json::json!("/**")
            })
            .expect("admin grant on /** present");
        let can: Vec<&str> = admin_grant["can"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c.as_str())
            .collect();
        assert!(can.contains(&"transfer"), "admin must be granted transfer");
        assert!(can.contains(&"delete"), "admin must be granted delete");

        // User namespaces live under the reserved /u/ container, keyed on the
        // owner: `/u/$owner/**` (not root-level `/$owner/**`).
        let owner_grant = v["grants"].as_array().unwrap().iter().find(|g| {
            g["to"] == serde_json::json!("owner") && g["on"] == serde_json::json!("/u/$owner/**")
        });
        assert!(
            owner_grant.is_some(),
            "owner namespace grant must be /u/$owner/**"
        );

        // The checkpoint authority is granted CREATE (only) on /sys/checkpoints/**,
        // matched by its public key (not a bare name, which would canonicalize-mismatch).
        let ckpt_grant = v["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| {
                g["to"].get("key").is_some() && g["on"] == serde_json::json!("/sys/checkpoints/**")
            })
            .expect("checkpointer key grant present");
        assert!(
            ckpt_grant["to"]["key"]
                .as_str()
                .unwrap()
                .starts_with("mldsa44:"),
            "checkpointer grant must match by typed pubkey"
        );
        let ckpt_can: Vec<&str> = ckpt_grant["can"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c.as_str())
            .collect();
        assert_eq!(
            ckpt_can,
            vec!["create"],
            "checkpointer must have create only (write-once), not update"
        );
        // And a key-rooted checkpointer identity exists.
        assert!(
            msgs.iter().any(|m| m.path.to_string() == "/sys/names/" && m.id.as_str() == "sys-checkpointer"),
            "sys-checkpointer identity must be registered at genesis"
        );
        assert!(
            !v["grants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["on"] == serde_json::json!("/$owner/**")),
            "root-level /$owner/** grant must be gone (moved under /u/)"
        );
    }

    #[test]
    fn mingo_genesis_emits_ordered_batch_with_root_policy_closing_the_prefix() {
        let domain_key = SigningKey::generate();
        let sys_key = SigningKey::generate();
        let communities = [
            MingoCommunity {
                id: "cooks",
                name: "Cooks",
                description: "Home cooks.",
                issuer: "cooks@mingo.place",
            },
            MingoCommunity {
                id: "woodworking",
                name: "Woodworking",
                description: "Makers.",
                issuer: "woodworking@mingo.place",
            },
            MingoCommunity {
                id: "homelab",
                name: "Homelab",
                description: "Self-hosters.",
                issuer: "homelab@mingo.place",
            },
        ];
        let ckpt_key = SigningKey::generate();
        let batch = mingo_genesis(
            &domain_key,
            &sys_key,
            &ckpt_key,
            "mingo.place",
            "id.mingo.place",
            &communities,
            Some(1_700_000_000),
            None,
            &[],
        );

        // The batch parses into a stream of well-formed, signature-valid messages.
        let msgs = wire::parse_batch(&batch).expect("batch parses");
        for msg in &msgs {
            sbo_core::message::verify_message(msg).expect("each message verifies");
        }

        // 1 domain + 1 sys + 1 checkpointer + 2 trust (brokers, the bar; no
        // attester key given) + 3 communities * 3 + 1 root policy = 15.
        assert_eq!(msgs.len(), 15);
        // Plain Mode B (no evidence): domain, sys, then the root policy,
        // written exactly once.
        let at: Vec<usize> = msgs
            .iter()
            .enumerate()
            .filter(|(_, m)| m.path.to_string() == "/sys/policies/" && m.id.as_str() == "root")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at, vec![2]);
        assert_eq!(msgs[2].content_schema.as_deref(), Some("policy.v2"));
    }

    #[test]
    fn self_certifying_mode_b_seeds_dnssec_and_refs_it() {
        let domain_key = SigningKey::generate();
        let sys_key = SigningKey::generate();
        let ckpt_key = SigningKey::generate();
        let evidence: &[u8] = b"fake-dnssec-chain-bytes";

        let batch = mingo_genesis(
            &domain_key,
            &sys_key,
            &ckpt_key,
            "mingo.place",
            "browserid.me",
            &[],
            Some(1_700_000_000),
            Some(evidence),
            &[],
        );
        let msgs = wire::parse_batch(&batch).expect("batch parses");

        // A dnssec.v2 object is seeded at /sys/dnssec/mingo.place, BEFORE the domain object…
        let dnssec_idx = msgs
            .iter()
            .position(|m| {
                m.path.to_string() == "/sys/dnssec/"
                    && m.id.as_str() == "mingo.place"
                    && m.content_schema.as_deref() == Some("dnssec.v2")
            })
            .expect("dnssec.v2 seeded");
        let domain_idx = msgs
            .iter()
            .position(|m| m.path.to_string() == "/sys/domains/" && m.id.as_str() == "mingo.place")
            .expect("domain object present");
        assert!(dnssec_idx < domain_idx, "dnssec.v2 must precede domain.v1");
        assert_eq!(msgs[dnssec_idx].payload.as_deref(), Some(evidence));
        // …and the domain object references it via Auth-Evidence: ref:.
        assert_eq!(
            msgs[domain_idx].auth_evidence.as_deref(),
            Some("ref:/sys/dnssec/mingo.place")
        );

        // Plain Mode B (no evidence): no dnssec object, no ref.
        let plain = mingo_genesis(
            &domain_key,
            &sys_key,
            &ckpt_key,
            "mingo.place",
            "browserid.me",
            &[],
            Some(1_700_000_000),
            None,
            &[],
        );
        let pmsgs = wire::parse_batch(&plain).unwrap();
        assert!(!pmsgs
            .iter()
            .any(|m| m.content_schema.as_deref() == Some("dnssec.v2")));
        let pdomain = pmsgs
            .iter()
            .find(|m| m.path.to_string() == "/sys/domains/")
            .unwrap();
        assert_eq!(pdomain.auth_evidence, None);
    }

    #[test]
    fn genesis_pins_the_bar_and_the_attester() {
        use sbo_core::attribution::TrustAnchors;
        let (domain_key, sys_key, ckpt_key) = (SigningKey::generate(), SigningKey::generate(), SigningKey::generate());
        let attester = browserid_core::KeyPair::generate().public_key();
        let build = |keys: &[browserid_core::PublicKey]| {
            let batch = mingo_genesis(&domain_key, &sys_key, &ckpt_key, "mingo.place", "browserid.me", &[], Some(1_700_000_000), None, keys);
            wire::parse_batch(&batch).expect("batch parses")
        };
        let msgs = build(&[attester]);
        let at = |id: &str| msgs.iter().position(|m| m.path.to_string() == "/sys/trust/" && m.id.as_str() == id);
        let policy = msgs.iter().position(|m| m.path.to_string() == "/sys/policies/" && m.id.as_str() == "root").unwrap();
        let (bar, att) = (at("dnssec-bar").expect("bar pinned"), at("attester").expect("attester pinned"));
        // Ordinary sys writes, after the policy that admits them.
        assert!(policy < bar && policy < att);
        let bar = TrustAnchors::parse_bar(msgs[bar].payload.as_ref().unwrap()).unwrap();
        assert_eq!(bar[0].algorithms, vec![18]);
        let keys = TrustAnchors::parse_attester(msgs[att].payload.as_ref().unwrap()).unwrap();
        assert_eq!((keys.len(), keys[0].algorithm), (1, 18));
        // With no key given, the bar is still pinned and no attester is.
        let msgs = build(&[]);
        assert!(msgs.iter().any(|m| m.id.as_str() == "dnssec-bar"));
        assert!(!msgs.iter().any(|m| m.id.as_str() == "attester"));
    }

    /// A self-certifying genesis for `domain`, proved by a synthetic attester.
    fn rehearsal_genesis(domain: &str, now: i64) -> (Vec<u8>, sbo_core::dnssec_fixture::SyntheticRoot, SigningKey, [SigningKey; 2]) {
        use sbo_core::dnssec_fixture::{browserid_txt_for_sbo_key, SyntheticRoot};
        let attester = SyntheticRoot::generate();
        let (domain_key, sys_key, ckpt_key) = (SigningKey::generate(), SigningKey::generate(), SigningKey::generate());
        let record = browserid_txt_for_sbo_key(&domain_key.public_key());
        let proof = attester.attester_evidence(domain, &record, now - 3600, now + 6 * 86400);
        let issuer = format!("cooks@{domain}");
        let communities = [MingoCommunity { id: "cooks", name: "Cooks", description: "Home cooks.", issuer: &issuer }];
        let mut batch = mingo_genesis(
            &domain_key, &sys_key, &ckpt_key, domain, "broker.example.com", &communities, Some(now),
            Some(&proof), &[attester.attester_key()],
        );
        let node_key = SigningKey::generate();
        batch.extend(machine_name(&domain_key, domain, "sys-node", &node_key));
        (batch, attester, sys_key, [ckpt_key, node_key])
    }

    /// The batch is a genesis the daemon accepts: the strict validator takes
    /// the four-message prefix, and every later sys write names `Owner: sys`
    /// (an unowned write is dropped as unattributed). The old order, root
    /// policy last, was refused outright; found on an sbo local chain.
    #[test]
    fn the_built_batch_is_a_valid_mode_b_genesis() {
        let now = 1_800_000_000;
        let (batch, attester, sys_key, _) = rehearsal_genesis("mingo.example.com", now);
        let msgs = wire::parse_batch(&batch).unwrap();
        // The machine names are certified by the domain key for their own keys.
        let domain_key = sbo_core::crypto::PublicKey::parse(
            &sbo_core::jwt::verify_domain(std::str::from_utf8(msgs[1].payload.as_ref().unwrap()).unwrap()).unwrap().public_key,
        )
        .unwrap();
        for name in ["sys-checkpointer", "sys-node"] {
            let m = msgs.iter().find(|m| m.path.to_string() == "/sys/names/" && m.id.as_str() == name).expect(name);
            let claims = sbo_core::jwt::verify_domain_certified_identity(std::str::from_utf8(m.payload.as_ref().unwrap()).unwrap(), &domain_key).unwrap();
            assert_eq!(claims.sub, format!("{name}@mingo.example.com"));
            assert_eq!(claims.public_key, m.signing_key.to_string());
        }
        let anchors = sbo_core::attribution::TrustAnchors::default().with_a_priori(&[attester.attester_key()]);
        let info = sbo_core::Genesis::validate_at(&msgs, Some(now), &anchors).expect("a valid genesis");
        assert_eq!(info.prefix_len, 4);
        assert_eq!(info.sys_key, sys_key.public_key());
        for m in &msgs[info.prefix_len..] {
            let name = format!("{}{}", m.path, m.id.as_str());
            if name.starts_with("/sys/names/") {
                continue; // a name record is owned by the name it creates
            }
            assert_eq!(m.owner.as_ref().map(|o| o.as_str()), Some("sys"), "{name}");
        }
        // The space config precedes the community policy that would refuse it.
        let pos = |path: &str, id: &str| msgs.iter().position(|m| m.path.to_string() == path && m.id.as_str() == id).unwrap();
        assert!(pos("/communities/cooks/spaces/general/", sbo_core::schema::COLLECTION_CONFIG_ID) < pos("/communities/cooks/", "root"));
    }

    /// Writes a rehearsal genesis and the attester key that proves it, for a
    /// run against a real daemon on an sbo local chain:
    ///
    ///   MINGO_REHEARSAL_DIR=/tmp/x cargo test -p mingo-app rehearsal_files -- --ignored
    ///   BROWSERID_ATTESTER_KEYS=$(cat /tmp/x/attester.key) sbo-daemon ...
    #[test]
    #[ignore = "writes files for a hand-run rehearsal; needs MINGO_REHEARSAL_DIR"]
    fn rehearsal_files() {
        let dir = std::path::PathBuf::from(std::env::var("MINGO_REHEARSAL_DIR").expect("MINGO_REHEARSAL_DIR"));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let (batch, attester, _, [ckpt_key, node_key]) = rehearsal_genesis("mingo.example.com", now);
        std::fs::write(dir.join("genesis.wire"), batch).unwrap();
        for (file, key) in [("checkpoint-key.json", &ckpt_key), ("node-key.json", &node_key)] {
            let json = serde_json::json!({ "secret_key": hex::encode(key.to_bytes()) });
            std::fs::write(dir.join(file), serde_json::to_vec(&json).unwrap()).unwrap();
        }
        std::fs::write(dir.join("attester.key"), attester.attester_key().to_string()).unwrap();
    }
}
