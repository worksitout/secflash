// Sample for sf-rs-sql, first half of a two-file case: the request is read here and handed on.
// The SQL is built in sql_vulnerable_split_service.rs, where the lines must be caught. Three
// ways to reach the other file: a function brought in with `use`, a function called by its
// full path, and a method of a struct defined there.
use axum::extract::{Query, State};
use serde::Deserialize;
use sqlx::PgPool;

use crate::sql_vulnerable_split_service::count_in_city;
use crate::sql_vulnerable_split_service::ParcelLookup;

#[derive(Deserialize)]
pub struct ParcelSearch {
    pub city: String,
    pub owner: String,
    pub term: String,
}

pub async fn in_city(State(pool): State<PgPool>, Query(search): Query<ParcelSearch>) -> String {
    count_in_city(&pool, &search.city).await.to_string()
}

pub async fn archived(State(pool): State<PgPool>, Query(search): Query<ParcelSearch>) -> String {
    crate::sql_vulnerable_split_service::archived_matching(&pool, &search.term).await.to_string()
}

pub async fn of_owner(State(pool): State<PgPool>, Query(search): Query<ParcelSearch>) -> String {
    let lookup = ParcelLookup::new(pool);
    lookup.of_owner(&search.owner).await.join(",")
}
