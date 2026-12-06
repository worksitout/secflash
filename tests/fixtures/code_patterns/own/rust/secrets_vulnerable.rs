// Sample for the Rust cookie key rule: the key that signs or encrypts cookies written in the code.
use axum_extra::extract::cookie::Key;

const COOKIE_KEY: &[u8] = b"a-very-long-cookie-signing-key-that-is-written-right-here-in-the-source";

pub fn signing_key() -> Key {
    Key::from(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") // expect: own-rs-cookie-key
}

pub fn from_const() -> Key {
    Key::from(COOKIE_KEY) // expect: own-rs-cookie-key
}

pub fn zeros() -> actix_web::cookie::Key {
    actix_web::cookie::Key::from(&[0u8; 64]) // expect: own-rs-cookie-key
}
