// Sample for sf-rs-xss (axum, actix-web): must be caught on the marked lines.
// Text from the request written into an HTML answer as it came.
use actix_web::http::header::ContentType;
use actix_web::{get, web, HttpResponse};
use axum::extract::Query;
use axum::http::header;
use axum::response::Html;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Greet {
    pub name: String,
}

pub async fn hello(Query(g): Query<Greet>) -> Html<String> {
    Html(format!("<h1>Hello {}</h1>", g.name)) // expect: sf-rs-xss
}

pub async fn hello_joined(Query(g): Query<Greet>) -> Html<String> {
    let page = "<h1>Hello ".to_string() + &g.name + "</h1>";
    Html(page) // expect: sf-rs-xss
}

pub async fn hello_typed(Query(g): Query<Greet>) -> impl axum::response::IntoResponse {
    let page = "<p>".to_string() + &g.name + "</p>";
    ([(header::CONTENT_TYPE, "text/html")], page) // expect: sf-rs-xss
}

#[get("/hi")]
async fn hi(g: web::Query<Greet>) -> HttpResponse {
    let page = "<p>Hi ".to_string() + &g.name + "</p>";
    HttpResponse::Ok().content_type("text/html; charset=utf-8").body(page) // expect: sf-rs-xss
}

#[get("/hey")]
async fn hey(g: web::Query<Greet>) -> HttpResponse {
    let page = "<p>Hey ".to_string() + &g.name + "</p>";
    HttpResponse::Ok().content_type(ContentType::html()).body(page) // expect: sf-rs-xss
}
