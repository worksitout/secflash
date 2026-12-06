// Sample for sf-rs-xss: must stay quiet. The text is escaped or cleaned first, goes through a
// template that escapes (askama), is a number, or is sent as plain text or JSON.
use askama::Template;
use axum::extract::{Path, Query};
use axum::response::Html;
use axum::Json;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Greet {
    pub name: String,
}

#[derive(Template)]
#[template(path = "hello.html")]
struct Hello<'a> {
    name: &'a str,
}

pub async fn escaped(Query(g): Query<Greet>) -> Html<String> {
    Html(format!("<h1>Hello {}</h1>", html_escape::encode_text(&g.name)))
}

pub async fn cleaned(Query(g): Query<Greet>) -> Html<String> {
    Html(ammonia::clean(&g.name))
}

pub async fn templated(Query(g): Query<Greet>) -> Html<String> {
    Html(Hello { name: &g.name }.render().unwrap())
}

pub async fn number(Path(n): Path<u32>) -> Html<String> {
    Html(format!("<p>Page {}</p>", n))
}

pub async fn plain(Query(g): Query<Greet>) -> String {
    format!("Hello {}", g.name)
}

pub async fn json(Query(g): Query<Greet>) -> Json<String> {
    Json(g.name)
}
