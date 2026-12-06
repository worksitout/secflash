// Sample for sf-rs-ssrf (axum, actix-web): must be caught on the marked lines. The server
// fetches an address the request picked, with reqwest, ureq, awc and a request built by hand.
use actix_web::{post, web, HttpResponse};
use axum::extract::{Json, Query, State};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Hook {
    pub url: String,
}

pub async fn preview(Query(hook): Query<Hook>) -> String {
    reqwest::get(&hook.url).await.unwrap().text().await.unwrap() // expect: sf-rs-ssrf
}

pub async fn deliver(State(client): State<reqwest::Client>, Json(hook): Json<Hook>) -> String {
    client.post(hook.url.as_str()).body("{}").send().await.unwrap(); // expect: sf-rs-ssrf
    String::new()
}

pub async fn fetch_icon(Query(hook): Query<Hook>) -> String {
    let icon = hook.url.clone() + "/favicon.ico";
    ureq::get(&icon).call().unwrap(); // expect: sf-rs-ssrf
    String::new()
}

pub async fn by_hand(Query(hook): Query<Hook>) -> String {
    let request = hyper::Request::builder().uri(&hook.url).body(String::new()).unwrap(); // expect: sf-rs-ssrf
    drop(request);
    String::new()
}

#[post("/ping")]
async fn ping(form: web::Form<Hook>) -> HttpResponse {
    let client = awc::Client::default();
    client.get(&form.url).send().await.unwrap(); // expect: sf-rs-ssrf
    HttpResponse::Ok().finish()
}
