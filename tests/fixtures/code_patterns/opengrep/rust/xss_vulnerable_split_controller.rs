// Sample for sf-rs-xss, first half of a two-file case: the request is read here and handed on.
// The page is made in xss_vulnerable_split_service.rs, where the line must be caught.
use axum::extract::Query;
use axum::response::Html;
use serde::Deserialize;

use crate::xss_vulnerable_split_service::search_page;

#[derive(Deserialize)]
pub struct Search {
    pub q: String,
}

pub async fn search(Query(s): Query<Search>) -> Html<String> {
    search_page(&s.q)
}
