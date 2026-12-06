// Sample for sf-rs-sql: must stay quiet. Values are bound as parameters (sqlx's query! macros
// and bind(), rusqlite's params!, tokio-postgres' $1), read as numbers or ids, checked against a
// list, picked by a match, or handed to diesel's query builder.
use axum::extract::{Path, Query, State};
use diesel::prelude::*;
use serde::Deserialize;
use sqlx::PgPool;

#[derive(Deserialize)]
pub struct Paging {
    pub page: String,
    pub sort: String,
    pub name: String,
}

const SORTS: [&str; 3] = ["name", "created", "total"];

pub async fn checked_macro(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let row = sqlx::query!("SELECT id FROM users WHERE name = $1", name).fetch_one(&pool).await.unwrap();
    row.id.to_string()
}

pub async fn bound(State(pool): State<PgPool>, Query(p): Query<Paging>) -> String {
    let rows = sqlx::query("SELECT id FROM users WHERE name = $1").bind(&p.name).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn typed_id(State(pool): State<PgPool>, Path(id): Path<i64>) -> String {
    let sql = format!("SELECT name FROM users WHERE id = {}", id);
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn parsed(State(pool): State<PgPool>, Query(p): Query<Paging>) -> String {
    let page = p.page.parse::<i64>().unwrap_or(1);
    let sql = "SELECT id FROM users LIMIT 20 OFFSET ".to_string() + &(page * 20).to_string();
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn parsed_into_a_typed_name(State(pool): State<PgPool>, Query(p): Query<Paging>) -> String {
    let page: u32 = p.page.parse().unwrap_or(1);
    let sql = "SELECT id FROM users LIMIT 20 OFFSET ".to_string() + &page.to_string();
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn listed(State(pool): State<PgPool>, Query(p): Query<Paging>) -> String {
    let sort = p.sort;
    if !SORTS.contains(&sort.as_str()) {
        return String::new();
    }
    let sql = "SELECT id FROM users ORDER BY ".to_string() + &sort;
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn matched(State(pool): State<PgPool>, Query(p): Query<Paging>) -> String {
    let column = match p.sort.as_str() {
        "created" => "created_at",
        "total" => "total",
        _ => "name",
    };
    let sql = format!("SELECT id FROM users ORDER BY {}", column);
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn rusqlite_params(State(db): State<Db>, Query(p): Query<Paging>) -> String {
    let conn = db.lock().unwrap();
    conn.execute("INSERT INTO visits (name) VALUES (?1)", rusqlite::params![p.name]).unwrap();
    String::new()
}

pub async fn postgres_params(State(client): State<Client>, Query(p): Query<Paging>) -> String {
    let rows = client.query("SELECT id FROM users WHERE name = $1", &[&p.name]).await.unwrap();
    rows.len().to_string()
}

pub async fn builder(State(pool): State<PgPool>, Query(p): Query<Paging>) -> String {
    let mut qb = sqlx::QueryBuilder::new("SELECT id FROM users WHERE name = ");
    qb.push_bind(p.name);
    let rows = qb.build().fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}

pub async fn diesel_dsl(State(db): State<DbPool>, Query(p): Query<Paging>) -> String {
    use crate::schema::users::dsl::*;
    let mut conn = db.get().unwrap();
    let found: Vec<User> = users.filter(name.eq(&p.name)).load(&mut conn).unwrap();
    found.len().to_string()
}

// Not a request: a value of the app's own.
pub async fn own_value(State(pool): State<PgPool>) -> String {
    let table = std::env::var("AUDIT_TABLE").unwrap_or_default();
    let sql = format!("SELECT count(*) FROM {}", table);
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    rows.len().to_string()
}
