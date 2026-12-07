//! HTTP handlers for the mingo.place primary IdP.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use browserid_core::keys::KeyPair;
use browserid_core::discovery::SupportDocument;
use serde::{Deserialize, Serialize};
use tower_cookies::cookie::{time::Duration as CookieDuration, SameSite};
use tower_cookies::{Cookie, Cookies};

use crate::config::Config;
use crate::error::AppError;
use crate::store::Store;
use crate::verify::verify_external_presentation;

pub const SESSION_COOKIE: &str = "mingo_session";

pub struct AppState {
    pub keypair: KeyPair,
    /// The shared **mingo-poster** agent signing key: mingo signs SBO objects
    /// on a consenting user's behalf with this one key, attaching a per-user
    /// agent cert (parent = the user) + the user-signed warrant (poster.rs).
    pub poster_key: KeyPair,
    pub store: Store,
    pub config: Config,
    /// Lazily-discovered signing key of the trusted broker (config.broker_domain),
    /// for verifying provisioning endorsements (tdxf). Cached after first fetch.
    pub broker_pubkey: std::sync::Mutex<Option<browserid_core::PublicKey>>,
}

impl AppState {
    pub fn new(keypair: KeyPair, poster_key: KeyPair, store: Store, config: Config) -> Self {
        Self {
            keypair,
            poster_key,
            store,
            config,
            broker_pubkey: std::sync::Mutex::new(None),
        }
    }
}

pub type Shared = Arc<AppState>;

// --------------------------------------------------------------------------
// GET /.well-known/browserid
// --------------------------------------------------------------------------
pub async fn well_known(State(st): State<Shared>) -> Json<serde_json::Value> {
    // Device-cert conformance: batch issuance (session-authed), the headless
    // mint, and the browser-facing device-authorization popup page.
    //
    // `keys` is the issuer key (protocol v2 §3.1): the `_browserid` record
    // holds only its hash, so a verifier reads the key here and checks it
    // against the authenticated record. `contact` is where the attester
    // sends notices about changes to that record.
    let mut doc = SupportDocument::new().with_keys(vec![st.keypair.public_key()]);
    if let Some(contact) = &st.config.contact {
        doc = doc.with_contact(contact.clone());
    }
    let doc = doc
        .with_device_cert("/device_cert")
        .with_access_cert("/access/mint")
        .with_device_authorization("/device-authorize");
    Json(serde_json::to_value(&doc).unwrap_or_else(|_| serde_json::json!({})))
}

// --------------------------------------------------------------------------
// POST /session/from-presentation  { presentation }  ->  { handle }
// Verifies the browserid dialog's access presentation for the user's external
// identity and sets a mingo.place session cookie keyed by that external email.
// --------------------------------------------------------------------------
#[derive(Deserialize)]
pub struct SessionReq {
    pub presentation: String,
}

#[derive(Serialize)]
pub struct SessionResp {
    pub handle: Option<String>,
    /// The user's external (sign-in) email — so the client can offer using it
    /// directly as a public identity.
    pub email: String,
    /// `"handle"`, `"email"`, or `null` (undecided) — lets a returning user
    /// skip the identity chooser.
    pub identity_mode: Option<String>,
    pub csrf: String,
}

pub async fn session_from_presentation(
    State(st): State<Shared>,
    cookies: Cookies,
    Json(req): Json<SessionReq>,
) -> Result<Json<SessionResp>, AppError> {
    let audience = st.config.app_origin.clone();
    let broker = st.config.broker_domain.clone();
    let presentation = req.presentation;

    // DNSSEC-rooted verification: resolve issuer keys from the authenticated
    // _browserid record (never .well-known), honoring hosted primaries (host=).
    let fetcher = browserid_dnssec::DnsFetcher::new()
        .map_err(|e| AppError::Internal(format!("dns resolver: {}", e)))?;
    let verified = verify_external_presentation(&presentation, &audience, &broker, &fetcher)
        .await
        .map_err(AppError::InvalidAssertion)?;
    let email = verified.email;
    if let Some(scopes) = &verified.agent {
        tracing::info!(agent = %email, ?scopes, "agent session (warrant-backed)");
    }

    reject_own_domain(&email, &st.config.domain)?;

    let account = st.store.find_or_create_account(&email)?;
    let (sid, csrf) = st.store.create_session(account.id)?;
    set_session_cookie(&cookies, &sid, st.config.allow_http_verify);

    Ok(Json(SessionResp {
        handle: account.handle,
        email: account.external_email,
        identity_mode: account.identity_mode,
        csrf,
    }))
}

// --------------------------------------------------------------------------
// POST /use_external  ->  { email }
// Record that the user chose to use their external email as their public
// identity instead of a local @mingo.place handle. Session-gated; no cert is
// issued (the external identity is certified by its own IdP/the broker).
// --------------------------------------------------------------------------
pub async fn use_external(
    State(st): State<Shared>,
    cookies: Cookies,
) -> Result<Json<ClaimResp>, AppError> {
    let account_id = require_session(&st, &cookies)?;
    st.store.set_identity_mode(account_id, "email")?;
    let email = st
        .store
        .get_account(account_id)?
        .map(|a| a.external_email)
        .ok_or(AppError::NotAuthenticated)?;
    Ok(Json(ClaimResp { email }))
}

// --------------------------------------------------------------------------
// GET /whoami  ->  { authenticated, handle }
// Lightweight session probe used by the /auth fallback page.
// --------------------------------------------------------------------------
#[derive(Serialize)]
pub struct WhoAmI {
    pub authenticated: bool,
    pub handle: Option<String>,
}

pub async fn whoami(State(st): State<Shared>, cookies: Cookies) -> Json<WhoAmI> {
    match require_session(&st, &cookies) {
        Ok(account_id) => {
            let handle = st
                .store
                .get_account(account_id)
                .ok()
                .flatten()
                .and_then(|a| a.handle);
            Json(WhoAmI {
                authenticated: true,
                handle,
            })
        }
        Err(_) => Json(WhoAmI {
            authenticated: false,
            handle: None,
        }),
    }
}

// --------------------------------------------------------------------------
// POST /claim_handle  { handle }  ->  { email }
// --------------------------------------------------------------------------
#[derive(Deserialize)]
pub struct ClaimReq {
    pub handle: String,
}

#[derive(Serialize)]
pub struct ClaimResp {
    pub email: String,
}

pub async fn claim_handle(
    State(st): State<Shared>,
    cookies: Cookies,
    Json(req): Json<ClaimReq>,
) -> Result<Json<ClaimResp>, AppError> {
    let account_id = require_session(&st, &cookies)?;
    let handle = normalize_handle(&req.handle)?;

    if !st.store.set_handle(account_id, &handle)? {
        return Err(AppError::HandleTaken);
    }
    st.store.set_identity_mode(account_id, "handle")?;
    Ok(Json(ClaimResp {
        email: format!("{}@{}", handle, st.config.domain),
    }))
}

// A public key on the wire is a typed key string (`<algorithm>:<base64url>`).
pub type PubKeyJson = String;

// --------------------------------------------------------------------------
// POST /admin/seed  (X-Admin-Token)  { external_email, handle }  ->  { email }
// Demo seeding: bind a handle to an external identity without the live flow.
// --------------------------------------------------------------------------
#[derive(Deserialize)]
pub struct SeedReq {
    pub external_email: String,
    pub handle: String,
}

/// Verify the `X-Admin-Token` header against the configured admin token. Fails
/// closed when no admin token is configured.
fn require_admin(st: &Shared, headers: &axum::http::HeaderMap) -> Result<(), AppError> {
    let expected = st
        .config
        .admin_token
        .as_deref()
        .ok_or(AppError::Forbidden)?;
    let provided = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided != expected {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

pub async fn admin_seed(
    State(st): State<Shared>,
    headers: axum::http::HeaderMap,
    Json(req): Json<SeedReq>,
) -> Result<Json<ClaimResp>, AppError> {
    require_admin(&st, &headers)?;
    let handle = normalize_handle(&req.handle)?;
    reject_own_domain(&req.external_email, &st.config.domain)?;
    let account = st.store.find_or_create_account(&req.external_email)?;
    if !st.store.set_handle(account.id, &handle)? {
        return Err(AppError::HandleTaken);
    }
    Ok(Json(ClaimResp {
        email: format!("{}@{}", handle, st.config.domain),
    }))
}

// --------------------------------------------------------------------------
// POST /admin/delete-account  (X-Admin-Token)  { external_email }
// Resets an identity so the next sign-in re-triggers the handle chooser.
// --------------------------------------------------------------------------
#[derive(Deserialize)]
pub struct DeleteReq {
    pub external_email: String,
}

pub async fn admin_delete_account(
    State(st): State<Shared>,
    headers: axum::http::HeaderMap,
    Json(req): Json<DeleteReq>,
) -> Result<Json<serde_json::Value>, AppError> {
    let expected = st
        .config
        .admin_token
        .as_deref()
        .ok_or(AppError::Forbidden)?;
    let provided = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided != expected {
        return Err(AppError::Forbidden);
    }
    let removed = st.store.delete_account(&req.external_email)?;
    Ok(Json(serde_json::json!({ "deleted": removed })))
}

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------
/// Reject the IdP's own domain as an *external* identity. A `<handle>@<domain>`
/// address must never become an `external_email` account: doing so creates a
/// self-referential loop (the handle email logs in and claims its own handle)
/// and pollutes the handle namespace. Users must sign in with a real external
/// email; the `<handle>@<domain>` identity is *issued* by this IdP, never an input.
fn reject_own_domain(email: &str, domain: &str) -> Result<(), AppError> {
    let email_domain = email.rsplit('@').next().unwrap_or("");
    if email_domain.eq_ignore_ascii_case(domain) {
        return Err(AppError::BadRequest(format!(
            "{email} cannot be used to sign in — it is a @{domain} identity issued by this \
             service, not an external email. Sign in with your real email instead."
        )));
    }
    Ok(())
}

pub(crate) fn require_session(st: &Shared, cookies: &Cookies) -> Result<i64, AppError> {
    let sid = cookies.get(SESSION_COOKIE).map(|c| c.value().to_string());
    let sid = sid.ok_or(AppError::NotAuthenticated)?;
    st.store
        .account_for_session(&sid)?
        .ok_or(AppError::NotAuthenticated)
}

// --------------------------------------------------------------------------
// POST /logout  ->  { success }
// Real sign-out: invalidate the server session AND clear the cookie. (mingo-web's
// old client-only signOut left the session valid, so a stale cookie could still
// mint certs via /cert_key — see mingo-n153.) Scoped to the mingo.place session;
// the browserid broker session is separate and untouched.
// --------------------------------------------------------------------------
pub async fn logout(
    State(st): State<Shared>,
    cookies: Cookies,
) -> Result<Json<serde_json::Value>, AppError> {
    if let Some(c) = cookies.get(SESSION_COOKIE) {
        // Full sign-out: end ALL of the account's sessions, not just this cookie's,
        // so stale sessions can't linger and keep authorizing /cert_key
        // (mingo session hygiene). Falls back to deleting just this session if the
        // cookie doesn't resolve to an account.
        match st.store.account_for_session(c.value())? {
            Some(account_id) => st.store.delete_account_sessions(account_id)?,
            None => st.store.delete_session(c.value())?,
        }
    }
    clear_session_cookie(&cookies, st.config.allow_http_verify);
    Ok(Json(serde_json::json!({ "success": true })))
}

/// Expire the session cookie. Attributes must match `set_session_cookie` (path +
/// SameSite/Secure) or the browser won't overwrite the third-party-context cookie.
fn clear_session_cookie(cookies: &Cookies, dev_insecure: bool) {
    let mut b = Cookie::build((SESSION_COOKIE, ""))
        .path("/")
        .http_only(true)
        .max_age(CookieDuration::seconds(0));
    b = if dev_insecure {
        b.same_site(SameSite::Lax)
    } else {
        b.same_site(SameSite::None).secure(true)
    };
    cookies.add(b.build());
}

fn set_session_cookie(cookies: &Cookies, sid: &str, dev_insecure: bool) {
    // The /provision page runs in a hidden iframe inside the broker dialog
    // (top origin = browserid.me), so the cookie is a third-party context and
    // must be SameSite=None; Secure to be sent. In dev (http) fall back to Lax.
    let mut b = Cookie::build((SESSION_COOKIE, sid.to_string()))
        .path("/")
        .http_only(true)
        .max_age(CookieDuration::days(30));
    b = if dev_insecure {
        b.same_site(SameSite::Lax)
    } else {
        b.same_site(SameSite::None).secure(true)
    };
    cookies.add(b.build());
}

/// Validate + normalize a handle: lowercase, `[a-z0-9._-]`, 1..=31, alnum start.
/// Handles that must never be issued as `<handle>@<domain>` identities. Issuing a
/// cert for e.g. `sys@<domain>` would let the holder be attributed as the on-chain
/// `sys` identity (the root policy's `admin` role) — a privilege escalation. On-chain
/// system principals are key-rooted; nobody should reach them via the email onramp.
///
/// The reservation is STRUCTURAL: `sys` and the entire `sys-*` namespace are
/// reserved, so every current and FUTURE system authority under the `sys-<role>`
/// convention (e.g. `sys-checkpointer`) is auto-reserved without editing this list.
/// The remaining entries are conventionally-sensitive email local-parts.
const RESERVED_HANDLES: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "superuser",
    "postmaster",
    "hostmaster",
    "webmaster",
    "abuse",
    "security",
    "noreply",
    "no-reply",
    "mailer-daemon",
    "daemon",
];

/// A handle is reserved if it is `sys`, lives in the `sys-*` system namespace, or
/// is a conventionally-sensitive address. Input is already lowercased/trimmed.
fn handle_is_reserved(h: &str) -> bool {
    h == "sys" || h.starts_with("sys-") || RESERVED_HANDLES.contains(&h)
}

pub(crate) fn normalize_handle(raw: &str) -> Result<String, AppError> {
    normalize_name(raw, false)
}

/// Like [`normalize_handle`] but allows `+` for `<handle>+<suffix>`
/// subaddressing — agent identities (mingo-ua8w) may use it; human handles
/// may not. Reservations (`sys`/`sys-*`, …) apply either way.
pub(crate) fn normalize_agent_name(raw: &str) -> Result<String, AppError> {
    normalize_name(raw, true)
}

fn normalize_name(raw: &str, allow_plus: bool) -> Result<String, AppError> {
    let h = raw.trim().to_lowercase();
    let max = if allow_plus { 64 } else { 31 };
    if h.is_empty() || h.len() > max {
        return Err(AppError::InvalidHandle(format!("must be 1–{max} chars")));
    }
    let mut chars = h.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(AppError::InvalidHandle(
            "must start with a letter or digit".into(),
        ));
    }
    let ok = |c: char| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || (allow_plus && c == '+')
    };
    if !h.chars().all(ok) {
        return Err(AppError::InvalidHandle(
            "disallowed character in name".into(),
        ));
    }
    if handle_is_reserved(&h) {
        return Err(AppError::InvalidHandle("this handle is reserved".into()));
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_own_domain_as_external_identity() {
        // The IdP's own domain (and case variants) must be rejected as a sign-in email.
        assert!(reject_own_domain("dan@mingo.place", "mingo.place").is_err());
        assert!(reject_own_domain("danmills@mingo.place", "mingo.place").is_err());
        assert!(reject_own_domain("dan@MINGO.PLACE", "mingo.place").is_err());
        // Real external emails are allowed.
        assert!(reject_own_domain("danmills@sandmill.org", "mingo.place").is_ok());
        assert!(reject_own_domain("user@gmail.com", "mingo.place").is_ok());
    }

    #[test]
    fn handle_validation() {
        assert_eq!(normalize_handle("Dan").unwrap(), "dan");
        assert_eq!(normalize_handle(" dan_m.1-x ").unwrap(), "dan_m.1-x");
        assert!(normalize_handle("").is_err());
        assert!(normalize_handle(".leadingdot").is_err());
        assert!(normalize_handle("has space").is_err());
        assert!(normalize_handle("bad!").is_err());
        assert!(normalize_handle(&"x".repeat(32)).is_err());
    }

    #[test]
    fn issued_device_cert_verifies_against_idp_key() {
        // The trustless contract: a device cert we issue for <handle>@mingo.place
        // verifies under the public key we publish (the one in the _browserid TXT).
        use browserid_core::device::{DeviceCert, Holder, Purpose};
        let idp = KeyPair::generate();
        let user = KeyPair::generate();
        let cert = DeviceCert::create(
            "mingo.place",
            &user.public_key(),
            Purpose::Authentication,
            Holder::new("br000000.main").unwrap(),
            vec!["dan@mingo.place".to_string()],
            chrono::Duration::days(90),
            &idp,
            None,
        )
        .unwrap();
        let parsed = DeviceCert::parse(cert.encoded()).unwrap();
        assert!(parsed.verify(&idp.public_key()).is_ok());
        // A different key must NOT validate it.
        assert!(parsed.verify(&KeyPair::generate().public_key()).is_err());
    }

    #[test]
    fn reserved_handles_are_rejected() {
        // Privileged on-chain principals must not be claimable via the email onramp
        // (issuing sys@<domain> → attributed as the on-chain `sys` admin identity).
        for h in [
            "sys",
            "Sys",
            " SYS ",
            "admin",
            "root",
            "sys-checkpointer",
            "sys-moderator",
            "SYS-anything",
        ] {
            assert!(
                matches!(normalize_handle(h), Err(AppError::InvalidHandle(_))),
                "reserved handle {h:?} must be rejected"
            );
        }
        // Ordinary handles still pass — including a "sys"-substring that isn't the
        // reserved `sys` / `sys-*` namespace.
        assert_eq!(normalize_handle(" Dan ").unwrap(), "dan");
        assert!(
            normalize_handle("system").is_ok(),
            "not in the sys- namespace"
        );
        assert!(
            normalize_handle("sysadmin").is_ok(),
            "sysadmin != sys / sys-*"
        );
    }
}

// --------------------------------------------------------------------------
// GET / — the web app's page, told where this deployment lives
// --------------------------------------------------------------------------

/// The broker script address written in `mingo-web/index.html`.
const PAGE_BROKER_SCRIPT: &str = "https://browserid.me/include.js";

/// The web app has the production addresses built in. Serve its page with
/// this deployment's own (daemon, broker, identity domain, database), so a
/// deployment that is not production does not read and sign in at production.
pub fn spa_page(config: &Config, page: &str) -> String {
    let broker = crate::poster::origin_for(&config.broker_domain);
    let settings = serde_json::json!({
        "daemon": config.daemon_url,
        "broker": broker,
        "domain": config.domain,
        "dbAudience": config.sbo_db_audience,
    })
    .to_string()
    // Inside a <script> element: never let a value close it.
    .replace('<', "\\u003c");
    let script = format!("{broker}/include.js");
    page.replace(
        &format!("<script src=\"{PAGE_BROKER_SCRIPT}\"></script>"),
        &format!("<script>window.MINGO_CONFIG = {settings};</script>\n  <script src=\"{script}\"></script>"),
    )
}

pub async fn spa_index(State(st): State<Shared>) -> Result<axum::response::Html<String>, AppError> {
    let page = tokio::fs::read_to_string(st.config.spa_dir.join("index.html"))
        .await
        .map_err(|e| AppError::Internal(format!("web app page: {e}")))?;
    Ok(axum::response::Html(spa_page(&st.config, &page)))
}

#[cfg(test)]
mod spa_page_tests {
    use super::*;

    #[test]
    fn the_page_carries_this_deployments_addresses() {
        let mut config = Config::from_env();
        config.domain = "mingo.example.com".into();
        config.broker_domain = "id.example.com".into();
        config.daemon_url = "https://da.example.com".into();
        config.sbo_db_audience = "sbo+raw://local:x:1/".into();
        let page = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../mingo-web/index.html")).unwrap();
        let out = spa_page(&config, &page);
        assert!(!out.contains("browserid.me"), "the production broker is still in the page");
        assert!(out.contains("<script src=\"https://id.example.com/include.js\"></script>"));
        assert!(out.contains("\"domain\":\"mingo.example.com\""));
        assert!(out.contains("\"daemon\":\"https://da.example.com\""));
        assert!(out.contains("\"dbAudience\":\"sbo+raw://local:x:1/\""));
    }
}
