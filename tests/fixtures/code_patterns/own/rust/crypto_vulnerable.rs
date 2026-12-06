// Sample for the Rust weak hashing rules: MD5 or SHA-1 on a password (medium), and elsewhere
// with no sign of what it is for (info).
use md5::{Digest, Md5};
use sha1::Sha1;

pub fn store_password(password: &str) -> String {
    format!("{:x}", md5::compute(password.as_bytes())) // expect: own-rs-pwhash
}

pub fn check_login(user: &User, given_password: &str) -> bool {
    let mut hasher = Sha1::new(); // expect: own-rs-pwhash
    hasher.update(given_password.as_bytes());
    hex::encode(hasher.finalize()) == user.password_hash
}

pub fn invite_code(email: &str) -> String {
    let digest = Md5::digest(email.as_bytes()); // expect: own-rs-weak-hash
    hex::encode(&digest[..6])
}
