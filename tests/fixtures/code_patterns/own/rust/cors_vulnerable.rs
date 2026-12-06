// Sample for the Rust CORS rule: every site may call the app with the visitor's cookies.
use actix_cors::Cors;
use actix_web::{App, HttpServer};
use tower_http::cors::{AllowOrigin, CorsLayer};

pub fn api_layer() -> CorsLayer {
    CorsLayer::very_permissive() // expect: own-rs-cors
}

pub fn mirrored() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::mirror_request()) // expect: own-rs-cors
        .allow_credentials(true)
}

pub fn any_with_a_predicate() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|_origin, _parts| true)) // expect: own-rs-cors
        .allow_credentials(true)
}

pub async fn serve() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new().wrap(Cors::default().allow_any_origin().supports_credentials()) // expect: own-rs-cors
    })
    .bind(("0.0.0.0", 8080))?
    .run()
    .await
}

pub fn admin() -> Cors {
    Cors::permissive() // expect: own-rs-cors
}
