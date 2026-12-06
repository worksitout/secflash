// Sample for sf-rs-sql that is NOT caught, kept so a change in Opengrep shows up: format!
// with the variable named inside the text ({name}) carries nothing, since the name is part of
// the string literal (server run of 2026-11-19). Our line rules don't read SQL in Rust either.
use axum::extract::{Path, State};
use sqlx::PgPool;

pub async fn by_captured(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let sql = format!("SELECT id FROM users WHERE name = '{name}'");
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}
