// Sample for sf-rs-ssrf: must stay quiet. The host is written out and the request only picks
// the path after it, the address is one of a fixed list, or the request picks a number.
use axum::extract::{Path, Query, State};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Repo {
    pub name: String,
    pub feed: String,
}

const FEEDS: [&str; 2] = ["https://status.example.com/feed", "https://blog.example.com/feed"];

pub async fn repo(State(client): State<reqwest::Client>, Query(repo): Query<Repo>) -> String {
    let url = format!("https://api.github.com/repos/{}", repo.name);
    client.get(&url).send().await.unwrap().text().await.unwrap()
}

pub async fn repo_joined(Query(repo): Query<Repo>) -> String {
    let url = "https://api.github.com/repos/".to_string() + &repo.name;
    reqwest::get(&url).await.unwrap().text().await.unwrap()
}

pub async fn feed(Query(repo): Query<Repo>) -> String {
    let feed = repo.feed;
    if !FEEDS.contains(&feed.as_str()) {
        return String::new();
    }
    reqwest::get(&feed).await.unwrap().text().await.unwrap()
}

pub async fn invoice(State(client): State<reqwest::Client>, Path(id): Path<u64>) -> String {
    let url = format!("https://billing.internal/invoices/{}", id);
    client.get(&url).send().await.unwrap().text().await.unwrap()
}
