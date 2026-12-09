use std::sync::Once;

static RUSTLS_PROVIDER: Once = Once::new();

pub(crate) fn ensure_rustls_provider() {
    RUSTLS_PROVIDER.call_once(|| {
        // rustls 0.23.48 deprecates the ring provider because ring has no
        // post-quantum key exchange. The SDK keeps ring on purpose: every TLS
        // crate here (reqwest, tokio-tungstenite, tokio-rustls) is built with
        // ring, and aws-lc-rs would give every user a C and CMake build
        // dependency. Moving to it is tracked in AUDIT.md and SUGGESTIONS.md.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}
