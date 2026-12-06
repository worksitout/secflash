// Sample for sf-rs-redirect (axum, actix-web): must be caught on the marked lines. The
// visitor is sent on to an address the request picked.
use actix_web::http::header;
use actix_web::{get, web, HttpResponse};
use axum::extract::Query;
use axum::response::Redirect;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Next {
    pub next: String,
}

pub async fn after_login(Query(q): Query<Next>) -> Redirect {
    Redirect::to(&q.next) // expect: sf-rs-redirect
}

pub async fn moved(Query(q): Query<Next>) -> Redirect {
    Redirect::permanent(q.next.as_str()) // expect: sf-rs-redirect
}

#[get("/out")]
async fn out(q: web::Query<Next>) -> HttpResponse {
    HttpResponse::Found().insert_header((header::LOCATION, q.next.clone())).finish() // expect: sf-rs-redirect
}

#[get("/go")]
async fn go(q: web::Query<Next>) -> web::Redirect {
    web::Redirect::to(q.next.clone()) // expect: sf-rs-redirect
}
