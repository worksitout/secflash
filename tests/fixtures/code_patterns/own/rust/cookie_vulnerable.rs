// Sample for the Rust cookie rule: a sign-in or session cookie with HttpOnly or Secure off.
use axum_extra::extract::cookie::{Cookie, CookieJar};

const SESSION_COOKIE: &str = "sid";

pub fn sign_in(jar: CookieJar, token: String) -> CookieJar {
    let cookie = Cookie::build(("auth_token", token))
        .path("/")
        .http_only(false) // expect: own-rs-cookie
        .build();
    jar.add(cookie)
}

pub fn remember(jar: CookieJar, id: String) -> CookieJar {
    let mut cookie = Cookie::new(SESSION_COOKIE, id);
    cookie.set_secure(false); // expect: own-rs-cookie
    jar.add(cookie)
}
