// Sample for the Rust cookie rule: must stay quiet. Flags left on, a cookie the page's own
// script reads (a theme), the flag from the app's setting, and plain http only in a debug build.
use axum_extra::extract::cookie::{Cookie, CookieJar};

pub fn sign_in(jar: CookieJar, token: String) -> CookieJar {
    jar.add(Cookie::build(("auth_token", token)).http_only(true).secure(true).build())
}

pub fn theme(jar: CookieJar, theme: String) -> CookieJar {
    jar.add(Cookie::build(("theme", theme)).http_only(false).build())
}

pub fn configured(jar: CookieJar, id: String, settings: &Settings) -> CookieJar {
    jar.add(Cookie::build(("session", id)).secure(settings.https).build())
}

pub fn local(jar: CookieJar, id: String) -> CookieJar {
    let mut cookie = Cookie::new("session", id);
    #[cfg(debug_assertions)]
    cookie.set_secure(false);
    jar.add(cookie)
}
