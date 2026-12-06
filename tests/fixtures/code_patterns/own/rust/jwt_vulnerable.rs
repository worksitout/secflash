// Sample for the Rust sign-in token rules (jsonwebtoken): signature not checked, expiry not
// checked, a short secret written in the code.
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};

const JWT_SECRET: &[u8] = b"secret";

pub fn read_claims(token: &str) -> Claims {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.insecure_disable_signature_validation(); // expect: own-rs-jwt-noverify
    decode::<Claims>(token, &DecodingKey::from_secret(&[]), &validation).unwrap().claims
}

pub fn peek(token: &str) -> Claims {
    jsonwebtoken::dangerous::insecure_decode::<Claims>(token).unwrap().claims // expect: own-rs-jwt-noverify
}

pub fn older_peek(token: &str) -> Claims {
    jsonwebtoken::dangerous_insecure_decode::<Claims>(token).unwrap().claims // expect: own-rs-jwt-noverify
}

pub fn lenient() -> Validation {
    let mut validation = Validation::default();
    validation.validate_exp = false; // expect: own-rs-jwt-lifetime
    validation
}

pub fn issue(claims: &Claims) -> String {
    encode(&Header::default(), claims, &EncodingKey::from_secret("changeme".as_ref())).unwrap() // expect: own-rs-jwt-secret
}

pub fn check(token: &str) -> Claims {
    let key = DecodingKey::from_secret(JWT_SECRET); // expect: own-rs-jwt-secret
    decode::<Claims>(token, &key, &Validation::default()).unwrap().claims
}
