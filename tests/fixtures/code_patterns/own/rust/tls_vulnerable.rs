// Sample for the Rust certificate rules: every way of switching the check off.
use std::sync::Arc;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};

pub fn payment_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true) // expect: own-rs-tls-off
        .build()
        .unwrap()
}

pub fn mail_client() -> native_tls::TlsConnector {
    native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(true).build().unwrap() // expect: own-rs-tls-off
}

pub fn newer_client() -> reqwest::Client {
    reqwest::Client::builder().tls_danger_accept_invalid_certs(true).build().unwrap() // expect: own-rs-tls-off
}

pub fn openssl_client() -> SslConnector {
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE); // expect: own-rs-tls-off
    connector.build()
}

#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert( // expect: own-rs-tls-off
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
}

pub fn rustls_client() -> rustls::ClientConfig {
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth()
}

// The app's own setting decides: reported, but lower.
pub fn configured(settings: &Settings) -> reqwest::Client {
    let mut builder = reqwest::Client::builder();
    if settings.accept_invalid_certs {
        builder = builder.danger_accept_invalid_certs(true); // expect: own-rs-tls-off-option
    }
    builder.danger_accept_invalid_hostnames(settings.insecure_tls).build().unwrap() // expect: own-rs-tls-off-option
}

pub fn openssl_configured(disable_tls_verification: bool) -> SslConnector {
    let mut ssl = SslConnector::builder(SslMethod::tls()).unwrap();
    if disable_tls_verification {
        ssl.set_verify(SslVerifyMode::NONE); // expect: own-rs-tls-off-option
    }
    ssl.build()
}
