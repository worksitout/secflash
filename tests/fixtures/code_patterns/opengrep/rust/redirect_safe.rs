// Sample for sf-rs-redirect: must stay quiet. The address starts with the app's own path, is
// checked to, is one of a fixed list, or the request only picks a number in it.
use axum::extract::{Path, Query};
use axum::response::Redirect;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Next {
    pub next: String,
    pub tab: String,
}

const PAGES: [&str; 2] = ["/home", "/settings"];

pub async fn tab(Query(q): Query<Next>) -> Redirect {
    Redirect::to(&format!("/settings?tab={}", q.tab))
}

pub async fn tab_joined(Query(q): Query<Next>) -> Redirect {
    Redirect::to(&("/settings?tab=".to_string() + &q.tab))
}

pub async fn local_only(Query(q): Query<Next>) -> Redirect {
    let next = q.next;
    if !next.starts_with('/') || next.starts_with("//") {
        return Redirect::to("/");
    }
    Redirect::to(&next)
}

pub async fn listed(Query(q): Query<Next>) -> Redirect {
    let next = q.next;
    if !PAGES.contains(&next.as_str()) {
        return Redirect::to("/");
    }
    Redirect::to(&next)
}

pub async fn order(Path(id): Path<i64>) -> Redirect {
    Redirect::to(&format!("/orders/{}", id))
}
