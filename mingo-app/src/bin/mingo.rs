//! `mingo` — Mingo application CLI. Emits signed SBO wire bytes for Mingo's
//! application-specific writes (aggregated genesis, community policy re-issue).
//! It only *builds and signs*; submission is a separate step (POST the wire to a
//! daemon's `/v1/submit`), keeping this tool decoupled from any live daemon.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use mingo_app::genesis::{community_policy_open, machine_name, mingo_genesis, MingoCommunity};
use sbo_core::keyring::Keyring;

#[derive(Parser)]
#[command(
    name = "mingo",
    about = "Mingo application CLI (emits signed SBO wire)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Build the Mingo aggregated genesis (domain-certified sys + pinned broker +
    /// the cooks/woodworking/homelab starter communities + hub root policy) and
    /// write the signed wire batch to --out.
    Genesis {
        /// Domain name for the domain-certified sys identity (e.g. mingo.place).
        #[arg(long)]
        domain: String,
        /// Pinned broker (defaults to id.<domain>).
        #[arg(long)]
        broker: Option<String>,
        /// Key alias for the sys identity (default: keyring default).
        #[arg(long)]
        key: Option<String>,
        /// Key alias for the domain identity (default: same as --key).
        #[arg(long)]
        domain_key: Option<String>,
        /// Transient domain key from a file (`{"secret_key":"<hex 32-byte seed>"}`,
        /// same shape as checkpoint-key.json) instead of a keyring alias — e.g. the
        /// `_browserid` provider key for self-certifying Mode B. Read once, never
        /// persisted to the keyring. Takes precedence over --domain-key.
        #[arg(long)]
        domain_key_file: Option<String>,
        /// Key alias for the checkpoint authority (default: freshly generated).
        /// This dedicated key is granted `create` on /sys/checkpoints/**; the
        /// daemon signs `checkpoint.v1` roots with it. Its secret is written to
        /// --checkpoint-key-out for deployment (never the sys key).
        #[arg(long)]
        checkpoint_key: Option<String>,
        /// File to write the checkpoint authority key (JSON {secret_key}) for the
        /// daemon's [checkpoint] key_file.
        #[arg(long, default_value = "checkpoint-key.json")]
        checkpoint_key_out: String,
        /// File to write the node key (JSON {secret_key}) for the daemon's
        /// [node] key_file. The genesis names it `sys-node`; the daemon signs
        /// its DNSSEC evidence refreshes with it. Freshly generated.
        #[arg(long, default_value = "node-key.json")]
        node_key_out: String,
        /// Self-certifying Mode B: path to the domain's `dnssec.v2` evidence (JSON:
        /// anchor, chain, issuer keys). Seeded at /sys/dnssec/<domain> and referenced
        /// by domain.v1 (`Auth-Evidence: ref:`). Use with --domain-key-file set to an
        /// issuer key the `_browserid` record lists. Omit for plain Mode B.
        #[arg(long)]
        dnssec_evidence: Option<String>,
        /// An attester key to pin at /sys/trust/attester, as a typed key
        /// (`mldsa44:<base64url>`). Repeat for more than one. With none, no
        /// attester is pinned.
        #[arg(long = "attester-key")]
        attester_keys: Vec<String>,
        /// File to write the signed wire batch to.
        #[arg(long, default_value = "genesis.wire")]
        out: String,
    },

    /// Authenticate this CLI as yourself against browserid (bean
    /// browserid-ng-wmgb). Runs the RFC 8628 device-code flow — prints a
    /// verification URL you approve in the browser — then obtains a per-audience
    /// warrant for the mingo repo so writes attribute to you via `as:`. The
    /// credential is stored under ~/.mingo (0600) for silent reuse.
    Login {
        /// Broker / registrar origin (endorses provisioning, hosts consent).
        #[arg(long, default_value = mingo_app::login::DEFAULT_BROKER)]
        broker: String,
        /// Override the target IdP (defaults to the one in the signed delegation).
        #[arg(long)]
        idp: Option<String>,
        /// Warrant audience — must identify the mingo SBO database (bare
        /// `sbo+raw://chain:appId/`; `sbo://` is rejected on chain).
        #[arg(long, default_value = mingo_app::login::DEFAULT_AUDIENCE)]
        audience: String,
        /// Scope preset: `post` (normal user, default) or `admin` (operator CLI).
        #[arg(long, default_value = "post")]
        scope: String,
        /// Desired agent handle (local-part). The IdP generates one if omitted.
        #[arg(long)]
        handle: Option<String>,
    },

    /// Show the logged-in identity (parent user + agent) and validate the stored
    /// credential (cert freshness + held warrants).
    Whoami,

    /// Post to a community space as the logged-in user, proving end-to-end `as:`
    /// attribution. DRY-RUN by default (prints the write plan); pass --execute to
    /// submit to the daemon and read the object back to confirm its author.
    Post {
        /// Community id (e.g. cooks).
        community: String,
        /// Space id (e.g. general).
        space: String,
        /// Post body text.
        text: String,
        /// Warrant audience (must match the one authorized at login).
        #[arg(long, default_value = mingo_app::login::DEFAULT_AUDIENCE)]
        audience: String,
        /// SBO daemon origin (submit + read-back).
        #[arg(long, default_value = mingo_app::login::DEFAULT_DAEMON)]
        daemon: String,
        /// Actually submit the write (default is a dry-run print).
        #[arg(long)]
        execute: bool,
    },

    /// Re-issue a community's policy as OPEN + community-scoped (anyone can join
    /// by self-issuing a `membership:<id>` attestation). Writes the signed wire
    /// to --out.
    OpenCommunity {
        /// Community id (e.g. cooks).
        community_id: String,
        /// Community issuer (e.g. cooks@mingo.place) — still governs bans.
        issuer: String,
        /// Key alias to sign with (must have authority over /communities/<id>/).
        #[arg(long)]
        key: Option<String>,
        /// File to write the signed wire bytes to.
        #[arg(long, default_value = "policy.wire")]
        out: String,
    },

    /// Seed a lived-in demo corpus (personas, memberships, posts/comments/
    /// upvotes with staggered ages, cross-persona vouches/badges) into a live
    /// daemon. Dry-run by default — prints the full write plan; pass --execute
    /// to provision personas at the IdP and submit.
    Seed {
        /// IdP origin (its host is the identity domain, e.g. mingo.place).
        #[arg(long, default_value = "https://mingo.place")]
        idp: String,
        /// SBO daemon origin to submit to.
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        /// Corpus JSON file (defaults to the embedded corpus).
        #[arg(long)]
        corpus: Option<String>,
        /// Sys key file (`ed25519:<hex>` keyring export, e.g.
        /// ~/secure-backup/mingo-sys.key, or JSON {"secret_key": <hex>}).
        /// When given, each community's spaces/general `_config` is temporarily
        /// widened to a 45-day authoring lag so true corpus ages (~30d) land,
        /// then restored to the genesis 24h. Without it, ages are compressed
        /// to fit under 20h.
        #[arg(long)]
        sys_key: Option<String>,
        /// Actually provision + submit (default is a dry-run print).
        #[arg(long)]
        execute: bool,
        /// Broker (fallback IdP) origin — mints certs for external-identity
        /// personas via its admin endpoint.
        #[arg(long, default_value = "https://browserid.me")]
        broker: String,
        /// Env var holding the broker admin token (X-Admin-Token) for
        /// external-identity cert mints.
        #[arg(long, default_value = "BROKER_ADMIN_TOKEN")]
        broker_admin_token_env: String,
        /// Warrant audience for digest-bot agent writes — must identify the
        /// production SBO database (mingo-idp MINGO_SBO_DB_AUDIENCE).
        #[arg(long, default_value = "sbo+raw://avail:turing:506/")]
        audience: String,
        /// Env var holding the IdP admin token (X-Admin-Token).
        #[arg(long, default_value = "MINGO_ADMIN_TOKEN")]
        admin_token_env: String,
    },

    /// Appoint a board-scoped moderator on the live chain: issue a
    /// `role:moderator:<commId>` `attestation.v1` attributed to the community
    /// issuer `<commId>@mingo.place` (which the regenesis-v5 policy binds the
    /// `role:moderator` capability to). DRY-RUN by default — prints the write
    /// plan; pass --execute to mint the issuer cert and submit.
    AppointModerator {
        /// Community id (e.g. cooks). Its issuer <commId>@mingo.place owns the
        /// attestation and is minted for the write.
        comm_id: String,
        /// The moderator's mingo identity — the attestation subject (e.g.
        /// asha@mingo.place).
        subject: String,
        /// IdP origin (its host is the identity domain, e.g. mingo.place).
        #[arg(long, default_value = "https://mingo.place")]
        idp: String,
        /// SBO daemon origin to submit to.
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        /// Env var holding the IdP admin token (X-Admin-Token).
        #[arg(long, default_value = "MINGO_ADMIN_TOKEN")]
        admin_token_env: String,
        /// Attestation `value` (cosmetic; policy matches on type + issuer).
        /// Defaults to "moderator".
        #[arg(long)]
        value: Option<String>,
        /// Expiry as ISO-8601 (RFC-3339), or `none`/absent for no expiry.
        #[arg(long)]
        expires: Option<String>,
        /// Actually mint the issuer cert + submit (default is a dry-run print).
        #[arg(long)]
        execute: bool,
        /// Explicitly request a dry-run print (the default; accepted for clarity
        /// and ignored — only --execute submits).
        #[arg(long)]
        dry_run: bool,
    },

    /// Run live-chain authorization scenarios against the SBO chain: provision
    /// disposable `livetest-*@mingo.place` identities, perform attributed
    /// writes, and assert head state (PRESENT/ABSENT) — validating the
    /// policy-delegation model (capture fix, memberships, owner/moderator
    /// semantics). DRY-RUN by default (prints the scenario plan); pass
    /// --execute to write to the live chain.
    LiveTest {
        /// IdP origin (its host is the identity domain, e.g. mingo.place).
        #[arg(long, default_value = "https://mingo.place")]
        idp: String,
        /// SBO daemon origin (reads + submit).
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        /// Env var holding the IdP admin token (X-Admin-Token).
        #[arg(long, default_value = "MINGO_ADMIN_TOKEN")]
        admin_token_env: String,
        /// Sys key file for the P2-P4 policy scenarios (S9-S13). Same format as
        /// `seed --sys-key` (`ed25519:<hex>` or JSON `{"secret_key": <hex>}`).
        #[arg(long, default_value = "~/secure-backup/mingo-sys.key")]
        sys_key_file: String,
        /// Restrict to specific scenarios, comma-separated (e.g. --only S1,S2).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Keep test objects on-chain at the end (skip the cleanup report).
        #[arg(long)]
        keep: bool,
        /// Actually provision + write to the LIVE chain (default: print plan).
        #[arg(long)]
        execute: bool,
    },

    /// Create a community and its spaces on the LIVE chain.
    ///
    /// `genesis` seeds the starter communities and nothing else could create
    /// one afterwards, so a new community used to mean a regenesis. This writes
    /// exactly what genesis writes — descriptor, the community's own policy,
    /// and a collection config per space — as ordinary governed writes signed
    /// by the admin key. DRY-RUN by default; pass --execute.
    CreateCommunity {
        /// Community id — becomes the path segment, e.g. `agents`.
        #[arg(long)]
        id: String,
        /// Display name.
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: Option<String>,
        /// Attestation issuer for membership and bans, e.g. `agents@mingo.place`.
        #[arg(long)]
        issuer: String,
        /// Space to create; repeat for several. Order is preserved.
        #[arg(long = "space")]
        spaces: Vec<String>,
        /// Issuer-attested membership instead of open self-issued membership.
        #[arg(long)]
        attested: bool,
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        #[arg(long, default_value = "sbo+raw://avail:turing:506/")]
        repo: String,
        #[arg(long, default_value = "~/secure-backup/mingo-sys.key")]
        sys_key_file: String,
        /// Delete an existing community's descriptor and policy first, then
        /// write it again. Only for a community with nothing in it.
        #[arg(long)]
        replace: bool,
        /// Actually submit (default is a dry-run print).
        #[arg(long)]
        execute: bool,
    },

    /// Merge an application's grants and restrictions INTO the live root policy.
    ///
    /// This is a shared base chain: more than one application may keep objects
    /// on it, and the root policy is a single object, so an application's needs
    /// must be ADDED rather than written over. Only the chain admin key can
    /// perform the edit.
    ///
    /// Append-only and idempotent: entries already present are skipped. DRY-RUN
    /// by default; pass --execute to submit.
    AddPolicyLayer {
        /// JSON `{ "grants": [...], "restrictions": [...], "retire": { "grants": [...], "restrictions": [...] } }`.
        #[arg(long)]
        layer_file: String,
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        /// Repo selector (the daemon follows several databases).
        #[arg(long, default_value = "sbo+raw://avail:turing:506/")]
        repo: String,
        #[arg(long, default_value = "~/secure-backup/mingo-sys.key")]
        sys_key_file: String,
        /// Actually submit (default is a dry-run print).
        #[arg(long)]
        execute: bool,
    },
    /// The chain admin deletes one object (junk a looser policy let in).
    /// Shows it first; DRY-RUN by default, --execute submits.
    DeleteObject {
        /// Container path, e.g. `/agreements/agr_x/alice@x.test/`.
        #[arg(long)]
        path: String,
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        #[arg(long, default_value = "sbo+raw://avail:turing:506/")]
        repo: String,
        #[arg(long, default_value = "~/secure-backup/mingo-sys.key")]
        sys_key_file: String,
        #[arg(long)]
        execute: bool,
    },
    /// Rewrite ONLY `roles.admin` in the LIVE root policy (/sys/policies/ id
    /// root) to migrate Mingo admin from the baked sys key to an external email
    /// identity. Fetches the current root policy, preserves every other field
    /// exactly, and re-posts a KEY-ROOTED policy.v2 update signed by the sys key.
    /// DRY-RUN by default (prints current vs proposed admin + a preservation
    /// proof); pass --execute to submit. Dropping the sys key from admin is an
    /// irreversible cutover and additionally requires --i-understand-cutover.
    SetRootAdmin {
        /// FULL admin member list (repeatable). Each entry is a key
        /// (`ed25519:<hex>` / `key:<hex>` → `{"key":...}`) or an email/name
        /// (→ `{"name":...}`). E.g. `--admin ed25519:564a… --admin
        /// danmills@sandmill.org` for the dual-admin transition.
        #[arg(long)]
        admin: Vec<String>,
        /// SBO daemon origin (read the current policy + submit the update).
        #[arg(long, default_value = "https://da.sandmill.org")]
        daemon: String,
        /// Sys key file (signs the update; ~ expanded).
        #[arg(long, default_value = "~/secure-backup/mingo-sys.key")]
        sys_key_file: String,
        /// Actually submit the update (default is a dry-run print).
        #[arg(long)]
        execute: bool,
        /// Acknowledge the irreversible cutover (proposed admin drops the sys key).
        #[arg(long)]
        i_understand_cutover: bool,
    },
}

/// Load a transient domain signing key from `{"secret_key":"<hex 32-byte seed>"}`
/// (the checkpoint-key.json shape). Used to sign genesis with the `_browserid`
/// provider key without importing it into the keyring.
fn load_domain_key_file(path: &str) -> Result<sbo_core::crypto::SigningKey> {
    let contents = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&contents).context("parsing domain key file")?;
    let secret = v
        .get("secret_key")
        .and_then(|s| s.as_str())
        .ok_or_else(|| anyhow::anyhow!("domain key file missing string field `secret_key`"))?;
    let raw = hex::decode(secret.trim()).context("decoding hex secret_key")?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("secret_key must be a 32-byte seed"))?;
    Ok(sbo_core::crypto::SigningKey::from_bytes(&arr))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let keyring = Keyring::open().context("opening keyring")?;

    match cli.command {
        Commands::Genesis {
            domain,
            broker,
            key,
            domain_key,
            domain_key_file,
            checkpoint_key,
            checkpoint_key_out,
            node_key_out,
            dnssec_evidence,
            attester_keys,
            out,
        } => {
            let attester_keys = attester_keys
                .iter()
                .map(|k| {
                    let key = browserid_core::PublicKey::parse(k)
                        .map_err(|e| anyhow::anyhow!("--attester-key: {e}"))?;
                    if key.algorithm() != browserid_core::Algorithm::MlDsa44 {
                        anyhow::bail!("--attester-key: an attester key is mldsa44");
                    }
                    Ok(key)
                })
                .collect::<Result<Vec<_>>>()?;
            if attester_keys.is_empty() {
                eprintln!("warning: no --attester-key; this genesis pins no attester");
            }
            let sys_alias = keyring.resolve_alias(key.as_deref())?;
            let sys_key = keyring.get_signing_key(&sys_alias)?;
            // Domain key: a transient file (browserid StoredKeypair seed — e.g. the
            // _browserid provider key) takes precedence, else a keyring alias.
            let (domain_signing_key, domain_key_desc) = match domain_key_file.as_deref() {
                Some(path) => (load_domain_key_file(path)?, format!("file `{path}`")),
                None => {
                    let alias = match domain_key.as_deref() {
                        Some(dk) => keyring.resolve_alias(Some(dk))?,
                        None => sys_alias.clone(),
                    };
                    (
                        keyring.get_signing_key(&alias)?,
                        format!("keyring `{alias}`"),
                    )
                }
            };
            // Dedicated checkpoint authority key — from a keyring alias, or freshly
            // generated for a brand-new chain. Its secret is written for the daemon.
            let (checkpoint_signing_key, checkpoint_source) = match checkpoint_key.as_deref() {
                Some(alias) => {
                    let a = keyring.resolve_alias(Some(alias))?;
                    let k = keyring.get_signing_key(&a)?;
                    (k, format!("keyring alias `{a}`"))
                }
                None => (
                    sbo_core::crypto::SigningKey::generate(),
                    "freshly generated".to_string(),
                ),
            };
            let broker = broker.unwrap_or_else(|| format!("id.{}", domain));

            // Starter communities (issuer = <id>@<domain>).
            let issuers: Vec<(String, String, String, String)> = [
                (
                    "cooks",
                    "Cooks",
                    "Home cooks swapping recipes and technique.",
                ),
                (
                    "woodworking",
                    "Woodworking",
                    "Makers, joinery, and finishing.",
                ),
                (
                    "homelab",
                    "Homelab",
                    "Self-hosters and home infrastructure.",
                ),
            ]
            .iter()
            .map(|(id, name, desc)| {
                (
                    (*id).to_string(),
                    (*name).to_string(),
                    (*desc).to_string(),
                    format!("{}@{}", id, domain),
                )
            })
            .collect();
            let communities: Vec<MingoCommunity> = issuers
                .iter()
                .map(|(id, name, desc, issuer)| MingoCommunity {
                    id,
                    name,
                    description: desc,
                    issuer,
                })
                .collect();

            let created_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .ok();

            let dnssec_bytes = match dnssec_evidence.as_deref() {
                Some(p) => {
                    Some(std::fs::read(p).with_context(|| format!("reading dnssec evidence {p}"))?)
                }
                None => None,
            };

            let mut wire = mingo_genesis(
                &domain_signing_key,
                &sys_key,
                &checkpoint_signing_key,
                &domain,
                &broker,
                &communities,
                created_at,
                dnssec_bytes.as_deref(),
                &attester_keys,
            );
            // The node's own name, so it can refresh DNSSEC evidence ahead of
            // its clients' writes (every write names an owner).
            let node_signing_key = sbo_core::crypto::SigningKey::generate();
            wire.extend(machine_name(&domain_signing_key, &domain, "sys-node", &node_signing_key));
            std::fs::write(&out, &wire).with_context(|| format!("writing {out}"))?;
            let node_key_file = serde_json::json!({ "secret_key": hex::encode(node_signing_key.to_bytes()) });
            write_private(&node_key_out, &serde_json::to_vec_pretty(&node_key_file)?)?;

            // Write the checkpoint authority key for the daemon (KEEP SECRET). The
            // genesis grants its `checkpointer` identity `create` on /sys/checkpoints/**.
            let key_file = serde_json::json!({
                "secret_key": hex::encode(checkpoint_signing_key.to_bytes()),
            });
            write_private(&checkpoint_key_out, &serde_json::to_vec_pretty(&key_file)?)
                .with_context(|| format!("writing {checkpoint_key_out}"))?;

            println!(
                "✓ wrote Mingo genesis (domain {}, broker {}, communities: {}) to {} ({} bytes, sys {}, domain {})",
                domain,
                broker,
                communities.iter().map(|c| c.id).collect::<Vec<_>>().join(", "),
                out,
                wire.len(),
                sys_alias,
                domain_key_desc,
            );
            println!(
                "✓ wrote checkpoint authority key ({}) to {} — deploy it to the daemon's [checkpoint] key_file and set publish=true (KEEP SECRET; pubkey {})",
                checkpoint_source,
                checkpoint_key_out,
                hex::encode(checkpoint_signing_key.public_key().bytes),
            );
            println!(
                "✓ wrote node key to {node_key_out} — deploy it to the daemon's [node] key_file (KEEP SECRET; named sys-node)"
            );
            println!(
                "\nSubmit: curl --data-binary @{} -H 'Content-Type: application/octet-stream' <daemon>/v1/submit",
                out
            );
        }
        Commands::Login {
            broker,
            idp,
            audience,
            scope,
            handle,
        } => {
            mingo_app::login::login(&mingo_app::login::LoginArgs {
                broker,
                idp,
                audience,
                scope,
                handle,
            })?;
        }
        Commands::Whoami => {
            mingo_app::login::whoami()?;
        }
        Commands::Post {
            community,
            space,
            text,
            audience,
            daemon,
            execute,
        } => {
            mingo_app::login::post(&mingo_app::login::PostArgs {
                community,
                space,
                text,
                audience,
                daemon,
                execute,
            })?;
        }
        Commands::OpenCommunity {
            community_id,
            issuer,
            key,
            out,
        } => {
            let alias = keyring.resolve_alias(key.as_deref())?;
            let signing_key = keyring.get_signing_key(&alias)?;
            let wire = community_policy_open(&signing_key, &community_id, &issuer);
            std::fs::write(&out, &wire).with_context(|| format!("writing {out}"))?;
            println!(
                "✓ wrote OPEN policy for /communities/{}/ (issuer {}) to {} ({} bytes, signed by {})",
                community_id, issuer, out, wire.len(), alias
            );
            println!(
                "\nSubmit: curl --data-binary @{} -H 'Content-Type: application/octet-stream' <daemon>/v1/submit",
                out
            );
        }
        Commands::Seed {
            idp,
            daemon,
            corpus,
            sys_key,
            execute,
            admin_token_env,
            broker,
            broker_admin_token_env,
            audience,
        } => {
            mingo_app::seed::run(&mingo_app::seed::SeedArgs {
                idp,
                daemon,
                broker,
                audience,
                corpus,
                sys_key,
                execute,
                admin_token_env,
                broker_admin_token_env,
            })?;
        }
        Commands::AppointModerator {
            comm_id,
            subject,
            idp,
            daemon,
            admin_token_env,
            value,
            expires,
            execute,
            dry_run: _,
        } => {
            mingo_app::appoint::run(&mingo_app::appoint::AppointArgs {
                comm_id,
                subject,
                idp,
                daemon,
                admin_token_env,
                value,
                expires,
                execute,
            })?;
        }
        Commands::LiveTest {
            idp,
            daemon,
            admin_token_env,
            sys_key_file,
            only,
            keep,
            execute,
        } => {
            mingo_app::livetest::run(&mingo_app::livetest::LiveTestArgs {
                idp,
                daemon,
                admin_token_env,
                sys_key_file,
                only,
                keep,
                execute,
            })?;
        }
        Commands::CreateCommunity { id, name, description, issuer, spaces, attested, daemon, repo, sys_key_file, replace, execute } => {
            mingo_app::create_community::run(&mingo_app::create_community::CreateCommunityArgs {
                id, name, description, issuer, spaces, open: !attested, daemon, repo, sys_key_file, replace, execute,
            })?;
        }
        Commands::AddPolicyLayer { layer_file, daemon, repo, sys_key_file, execute } => {
            mingo_app::add_policy_layer::run(&mingo_app::add_policy_layer::AddPolicyLayerArgs {
                layer_file, daemon, repo, sys_key_file, execute,
            })?;
        }
        Commands::DeleteObject { path, id, daemon, repo, sys_key_file, execute } => {
            mingo_app::delete_object::run(&mingo_app::delete_object::DeleteObjectArgs {
                path, id, daemon, repo, sys_key_file, execute,
            })?;
        }
        Commands::SetRootAdmin {
            admin,
            daemon,
            sys_key_file,
            execute,
            i_understand_cutover,
        } => {
            mingo_app::set_root_admin::run(&mingo_app::set_root_admin::SetRootAdminArgs {
                admin,
                daemon,
                sys_key_file,
                execute,
                i_understand_cutover,
            })?;
        }
    }

    Ok(())
}

/// Write a secret file readable by its owner only.
fn write_private(path: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).and_then(|mut f| f.write_all(bytes)).with_context(|| format!("writing {path}"))
}
