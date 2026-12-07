//! Runtime configuration (all via env, with sensible local-dev defaults).

use std::path::PathBuf;

use browserid_core::keys::KeyPair;

#[derive(Clone)]
pub struct Config {
    /// Address to bind the HTTP server.
    pub bind: String,
    /// The IdP / app domain (cert issuer, e.g. "mingo.place").
    pub domain: String,
    /// The RP origin that inbound assertions must be audienced to (the SPA origin).
    pub app_origin: String,
    /// The trusted broker domain that may issue certs for external secondary emails.
    pub broker_domain: String,
    /// Path to the persisted issuer keypair (an ML-DSA-44 seed, browserid-core StoredKeypair JSON).
    pub key_file: PathBuf,
    /// Path to the persisted shared **mingo-poster** agent keypair (the single
    /// server-side signer key used to post on consenting users' behalf).
    pub poster_key_file: PathBuf,
    /// The mingo SBO database this registrar's warrants are audienced to
    /// (`sbo+raw://…`), i.e. what a mingo-poster warrant must name so the
    /// daemon accepts the write. The `as:`-scoped warrant makes the effective
    /// author the delegating user.
    pub sbo_db_audience: String,
    /// Base URL of the sbo daemon that accepts writes (`/v1/submit`).
    pub daemon_url: String,
    /// Bearer token for the daemon's `/v1/submit` (`MINGO_DAEMON_TOKEN`). A
    /// public daemon admits a non-browser caller only with one of its
    /// `bearer_tokens`.
    pub daemon_token: Option<String>,
    /// Path to the SQLite store.
    pub db_path: PathBuf,
    /// Directory holding the IdP's own static assets (provision/auth pages + shims).
    pub static_dir: PathBuf,
    /// Directory holding the mingo-web SPA (served same-origin).
    pub spa_dir: PathBuf,
    /// Optional admin token gating the seed endpoint.
    pub admin_token: Option<String>,
    /// Allow plain-HTTP issuer discovery when verifying inbound assertions (dev only).
    pub allow_http_verify: bool,
    /// Headless agent provisioning (mingo-ua8w; spec: browserid-ng
    /// docs/specs/agent-provisioning-and-grant-api.md). Off by default;
    /// `/agent/*` and API-key management 404 until enabled.
    pub agent_provisioning: bool,
    /// Per-account cap on active agent identities (the sybil limit).
    pub agent_quota: usize,
    /// Email address published as `contact` in the support document: where
    /// the attester sends notices about `_browserid` record changes. Should
    /// not be at this IdP's own domain.
    pub contact: Option<String>,
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string()))
}

fn env_or(key: &str, default: impl Into<String>) -> String {
    std::env::var(key).unwrap_or_else(|_| default.into())
}

impl Config {
    pub fn from_env() -> Self {
        let sbo = home().join(".sbo");
        Self {
            bind: env_or("MINGO_IDP_BIND", "0.0.0.0:7891"),
            domain: env_or("MINGO_IDP_DOMAIN", "mingo.place"),
            app_origin: env_or("MINGO_APP_ORIGIN", "https://mingo.place"),
            broker_domain: env_or("MINGO_BROKER_DOMAIN", "browserid.me"),
            key_file: std::env::var("MINGO_IDP_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|_| sbo.join("mingo-idp-key.json")),
            poster_key_file: std::env::var("MINGO_POSTER_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|_| sbo.join("mingo-poster-key.json")),
            sbo_db_audience: env_or("MINGO_SBO_DB_AUDIENCE", "sbo+raw://avail:turing:506/"),
            daemon_url: env_or("MINGO_DAEMON_URL", "https://da.sandmill.org"),
            daemon_token: std::env::var("MINGO_DAEMON_TOKEN").ok().filter(|t| !t.is_empty()),
            db_path: std::env::var("MINGO_IDP_DB")
                .map(PathBuf::from)
                .unwrap_or_else(|_| sbo.join("mingo-idp.sqlite")),
            static_dir: std::env::var("MINGO_IDP_STATIC")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("static")),
            spa_dir: std::env::var("MINGO_SPA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("../mingo-web")),
            admin_token: std::env::var("MINGO_ADMIN_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            allow_http_verify: std::env::var("MINGO_ALLOW_HTTP")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            agent_provisioning: std::env::var("MINGO_AGENT_PROVISIONING")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            agent_quota: std::env::var("MINGO_AGENT_QUOTA")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
            contact: std::env::var("MINGO_IDP_CONTACT").ok().filter(|c| !c.is_empty()),
        }
    }
}

/// Load the IdP keypair, or generate+persist one (browserid-core StoredKeypair format:
/// `{ "secret_key": "<base64url-no-pad 32-byte seed>" }`). Mirrors the broker's
/// `config::load_or_generate_keypair` so a key generated by either tool is interchangeable.
pub fn load_or_generate_keypair(path: &std::path::Path) -> anyhow::Result<KeyPair> {
    load_or_generate_named_keypair("MINGO_IDP_SECRET", "MINGO_IDP_KEY_JSON", path)
}

/// [`load_or_generate_keypair`] parameterized by the env-var names holding the
/// seed / JSON, so a second key (the shared mingo-poster agent key) can be
/// loaded with its own precedence (`MINGO_POSTER_SECRET` / `MINGO_POSTER_KEY_JSON`
/// / its own file) without duplicating the format handling.
pub fn load_or_generate_named_keypair(
    secret_env: &str,
    json_env: &str,
    path: &std::path::Path,
) -> anyhow::Result<KeyPair> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // Deploy-friendly path: inject the raw base64url seed via env (no shell
    // metacharacters — survives `dokku config:set` cleanly). Highest precedence.
    if let Ok(secret) = std::env::var(secret_env) {
        let seed = b64.decode(secret.trim())?;
        return KeyPair::from_seed(&seed).map_err(|e| anyhow::anyhow!("invalid key seed: {}", e));
    }

    // Or inject the whole StoredKeypair JSON via env (filesystem-free deploy).
    if let Ok(json) = std::env::var(json_env) {
        let v: serde_json::Value = serde_json::from_str(&json)?;
        let secret = v
            .get("secret_key")
            .and_then(|s| s.as_str())
            .ok_or_else(|| anyhow::anyhow!("{json_env} missing secret_key"))?;
        let seed = b64.decode(secret)?;
        return KeyPair::from_seed(&seed).map_err(|e| anyhow::anyhow!("invalid key seed: {}", e));
    }

    if path.exists() {
        let contents = std::fs::read_to_string(path)?;
        let v: serde_json::Value = serde_json::from_str(&contents)?;
        let secret = v
            .get("secret_key")
            .and_then(|s| s.as_str())
            .ok_or_else(|| anyhow::anyhow!("key file missing secret_key"))?;
        let seed = b64.decode(secret)?;
        KeyPair::from_seed(&seed).map_err(|e| anyhow::anyhow!("invalid key seed: {}", e))
    } else {
        let kp = KeyPair::generate();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let secret = b64.encode(kp.secret_bytes());
        let json = serde_json::to_string_pretty(&serde_json::json!({ "secret_key": secret }))?;
        std::fs::write(path, json)?;
        tracing::info!("generated new mingo-idp key at {}", path.display());
        Ok(kp)
    }
}
