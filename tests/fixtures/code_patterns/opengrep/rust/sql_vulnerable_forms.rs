// Sample for sf-rs-sql (axum, sqlx): must be caught on the marked lines. One handler per way
// Rust builds or hands on text, each with the same request value (a Path<String>) and the same
// call, so a line that is not caught names the one form the rule does not follow.
use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use sqlx::PgPool;

#[derive(Deserialize)]
pub struct Search {
    pub name: String,
}

// format! with a {} placeholder.
pub async fn by_format(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let sql = format!("SELECT id FROM users WHERE name = '{}'", name);
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// format! written straight into the call.
pub async fn by_format_inline(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let rows = sqlx::query(&format!("SELECT id FROM users WHERE name = '{}'", name)).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// A String joined with +.
pub async fn by_plus(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &name + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// push_str onto a String.
pub async fn by_push(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let mut sql = String::from("SELECT id FROM users WHERE name = '");
    sql.push_str(&name);
    sql.push_str("'");
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// += onto a String.
pub async fn by_add_assign(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let mut sql = String::from("SELECT id FROM users WHERE name = '");
    sql += &name;
    sql += "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// A field of the struct the query string is read into.
pub async fn by_field(State(pool): State<PgPool>, Query(params): Query<Search>) -> String {
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &params.name + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

async fn tidy(text: String) -> String {
    text.trim().to_string()
}

// An .await between the request and the call.
pub async fn by_await(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let name = tidy(name).await;
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &name + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// ? on a Result or an Option.
pub async fn by_question_mark(
    State(pool): State<PgPool>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<String, StatusCode> {
    let name = params.get("name").ok_or(StatusCode::BAD_REQUEST)?;
    let sql = "SELECT id FROM users WHERE name = '".to_string() + name + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    Ok(rows.len().to_string())
}

// .clone()
pub async fn by_clone(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let copy = name.clone();
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &copy + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// .to_string()
pub async fn by_to_string(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let copy = name.to_string();
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &copy + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// .as_str()
pub async fn by_as_str(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let sql = "SELECT id FROM users WHERE name = '".to_string() + name.as_str() + "'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

// The call inside a closure that holds the text.
pub async fn by_closure(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &name + "'";
    let run = || sqlx::query(&sql); // expect: sf-rs-sql
    let rows = run().fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}
