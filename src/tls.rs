//! Process-wide rustls crypto provider.
//!
//! Two rustls providers are compiled into this binary: reqwest 0.13 (pulled in through
//! Petrel) enables `aws-lc-rs`, and sqlx's `tls-rustls` enables `ring`. With both present,
//! rustls cannot choose a process default, so the first TLS handshake that relies on the
//! default (the relay websocket in `petrel-firehose`) panics with "Could not automatically
//! determine the process-level CryptoProvider". Installing one provider explicitly before
//! any TLS client is built removes that ambiguity.

/// Install `aws-lc-rs` (the rustls default) as the process-level provider.
///
/// Call once at the very start of `main`, before any runtime or TLS client exists.
/// A second call is harmless: rustls keeps the first provider and reports an error,
/// which is ignored here because the outcome (a provider is installed) is the same.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use super::install_crypto_provider;

    #[test]
    fn installs_a_provider_so_default_client_config_builds() {
        install_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        // This is the call that panicked in petrel-firehose before the fix.
        let _ = rustls::ClientConfig::builder();
        // Idempotent.
        install_crypto_provider();
    }
}
