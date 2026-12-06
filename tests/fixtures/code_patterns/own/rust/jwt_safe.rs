// Sample for the Rust sign-in token rules: must stay quiet. The secret comes from the
// environment or is long, the token is read unchecked only to pick the key and then checked,
// an expired token is read to hand out a new one against a refresh token, and a test may do
// what it likes.
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};

pub fn issue(claims: &Claims) -> String {
    let secret = std::env::var("JWT_SECRET").expect("JWT_SECRET");
    encode(&Header::default(), claims, &EncodingKey::from_secret(secret.as_bytes())).unwrap()
}

pub fn long_key(claims: &Claims) -> String {
    let key = EncodingKey::from_secret(b"8f2c1e9a7b6d4c3f2e1a0b9c8d7e6f5a4b3c2d1e");
    encode(&Header::default(), claims, &key).unwrap()
}

pub fn by_issuer(token: &str, keys: &Keys) -> Claims {
    let unchecked = jsonwebtoken::dangerous::insecure_decode::<Claims>(token).unwrap();
    let key = keys.for_issuer(&unchecked.claims.iss);
    decode::<Claims>(token, key, &Validation::default()).unwrap().claims
}

// Only the issuer is read without a check, to look up that issuer's keys.
#[derive(Deserialize)]
pub struct UnverifiedClaims {
    pub iss: String,
}

impl UnverifiedClaims {
    pub fn decode(token: &str) -> Result<TokenData<Self>, Error> {
        jsonwebtoken::dangerous::insecure_decode(token)
    }
}

pub fn refresh(expired_token: &str, key: &DecodingKey) -> Claims {
    let mut validation = Validation::default();
    validation.validate_exp = false;
    decode::<Claims>(expired_token, key, &validation).unwrap().claims
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes() {
        let mut validation = Validation::default();
        validation.insecure_disable_signature_validation();
        validation.validate_exp = false;
        let _ = DecodingKey::from_secret(b"test");
    }
}
