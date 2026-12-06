// Sample for the Rust CORS rule: must stay quiet. Listed sites with sign-in, any site without
// sign-in, tower-http's Any with credentials (refused when the layer is built), and the open
// setting only in a debug build.
use actix_cors::Cors;
use axum::http::HeaderValue;
use tower_http::cors::{Any, CorsLayer};

pub fn listed() -> CorsLayer {
    CorsLayer::new()
        .allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap())
        .allow_credentials(true)
}

pub fn public_api() -> CorsLayer {
    CorsLayer::new().allow_origin(Any).allow_methods(Any)
}

pub fn refused_at_start() -> CorsLayer {
    CorsLayer::new().allow_origin(Any).allow_credentials(true)
}

pub fn any_site_no_cookies() -> Cors {
    Cors::default().allow_any_origin()
}

pub fn listed_actix() -> Cors {
    Cors::default().allowed_origin("https://app.example.com").supports_credentials()
}

pub fn for_local_work() -> Cors {
    if cfg!(debug_assertions) {
        Cors::permissive()
    } else {
        Cors::default().allowed_origin("https://app.example.com")
    }
}
