// Sample for the Rust weak hashing rules: must stay quiet. MD5 or SHA-1 to tell files and
// cached pages apart, a password hashed with argon2, SHA-1 inside an HMAC for one-time codes,
// and the hash in a test.
use argon2::{password_hash::PasswordHasher, Argon2};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;

pub fn etag(body: &[u8]) -> String {
    format!("\"{:x}\"", md5::compute(body))
}

pub fn gravatar_url(email: &str) -> String {
    let hash = Md5::digest(email.trim().to_lowercase().as_bytes());
    format!("https://www.gravatar.com/avatar/{}", hex::encode(hash))
}

pub fn upload_checksum(chunk: &[u8]) -> String {
    hex::encode(Sha1::digest(chunk))
}

pub fn hash_password(password: &str, salt: &SaltString) -> String {
    Argon2::default().hash_password(password.as_bytes(), salt).unwrap().to_string()
}

pub fn totp(secret: &[u8], counter: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).unwrap();
    mac.update(&counter.to_be_bytes());
    truncate(mac.finalize().into_bytes().as_slice())
}

#[cfg(test)]
mod tests {
    #[test]
    fn old_password_format() {
        let _ = md5::compute(b"password");
    }
}
