// Sample for the Rust certificate rules: must stay quiet. Checks left on, a server that does
// not ask visitors for a certificate, a verifier that really checks, and the switch only in a
// debug build, a test, a comment or a string.
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};

pub fn client() -> reqwest::Client {
    reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap()
}

pub fn server() -> SslAcceptor {
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acceptor.set_verify(SslVerifyMode::NONE);
    acceptor.build()
}

impl ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.pinned.as_slice() {
            return Ok(ServerCertVerified::assertion());
        }
        Err(rustls::Error::General("certificate does not match".into()))
    }
}

pub fn local_dev() -> reqwest::Client {
    let builder = reqwest::Client::builder();
    #[cfg(debug_assertions)]
    let builder = builder.danger_accept_invalid_certs(true);
    builder.build().unwrap()
}

pub fn dev_only() -> reqwest::Client {
    if cfg!(debug_assertions) {
        return reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
    }
    reqwest::Client::new()
}

// .danger_accept_invalid_certs(true) would turn the check off.
pub const NOTE: &str = "never call .danger_accept_invalid_certs(true) in production";

#[cfg(test)]
mod tests {
    #[test]
    fn talks_to_the_fake_server() {
        let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        drop(client);
    }
}
