// Sample for the Rust cookie key rule: must stay quiet. The key comes from the environment or
// is made at start, and a test may use a fixed one.
use axum_extra::extract::cookie::Key;

pub fn signing_key() -> Key {
    let secret = std::env::var("COOKIE_SECRET").expect("COOKIE_SECRET");
    Key::from(secret.as_bytes())
}

pub fn fresh() -> Key {
    Key::generate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_cookies() {
        let _key = Key::from(&[1u8; 64]);
    }
}
