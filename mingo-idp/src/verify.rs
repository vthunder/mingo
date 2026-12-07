//! Inbound presentation verification (device-cert model).
//!
//! The SPA hands us the 4-object access presentation the browserid dialog
//! produced for the user's external identity (audience = the app origin). We
//! verify it to root a mingo session.
//!
//! Verification is the shared conformant path, `browserid_rp::Verifier::
//! verify_dnssec`: each issuer's keys are resolved from its authenticated
//! `_browserid` record (real DNSSEC at the bar, else the attester), honoring
//! a hosted primary's `host=`; an identity's own domain is authoritative iff
//! it is an issuer, otherwise the accepted fallback broker may vouch for it;
//! and the three revocation refs are checked fail-closed.

use browserid_dnssec::DnsFetcher;
use browserid_rp::Verifier;

/// A verified external presentation: the certified email, plus the warrant
/// scopes when the presentation is scoped ("agent"-style).
pub struct VerifiedExternal {
    pub email: String,
    /// `Some(scopes)` iff the warrant carried a non-empty scope set — a scoped
    /// (delegated/"agent") grant at exactly this audience. `None` for an
    /// unscoped (plain-login/"user") warrant.
    pub agent: Option<Vec<String>>,
}

/// Verify a device-model access presentation
/// (`access_cert~assertion~warrant~config_cert`) and return the certified
/// external identity.
pub async fn verify_external_presentation(
    presentation: &str,
    audience: &str,
    trusted_broker: &str,
    fetcher: &DnsFetcher,
) -> Result<VerifiedExternal, String> {
    let verified = Verifier::new(audience)
        .accept_fallback(trusted_broker)
        .verify_dnssec(presentation, fetcher)
        .await
        .map_err(|e| format!("presentation invalid: {e:?}"))?;
    let agent = (!verified.scopes.is_empty()).then(|| verified.scopes.clone());
    Ok(VerifiedExternal { email: verified.email, agent })
}
