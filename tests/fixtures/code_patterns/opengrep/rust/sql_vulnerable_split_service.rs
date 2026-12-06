// Sample for sf-rs-sql, second half of a two-file case: nothing here reads a request. The
// values come from sql_vulnerable_split_controller.rs, and the marked lines must be caught.
use sqlx::PgPool;

// Brought in with `use` by the other file.
pub async fn count_in_city(pool: &PgPool, city: &str) -> i64 {
    let sql = "SELECT count(*) FROM parcels WHERE city = '".to_string() + city + "'";
    sqlx::query_scalar(&sql).fetch_one(pool).await.unwrap() // expect: sf-rs-sql
}

// Called by its full path. Not marked: a call written as crate::module::function(...) was not
// followed into this file on the server (2026-11-19); one brought in with `use` was. If this
// line comes out too, mark it.
pub async fn archived_matching(pool: &PgPool, term: &str) -> i64 {
    let sql = "SELECT count(*) FROM archive WHERE label LIKE '%".to_string() + term + "%'";
    sqlx::query_scalar(&sql).fetch_one(pool).await.unwrap()
}

// A method of a struct the other file makes.
pub struct ParcelLookup {
    pool: PgPool,
}

impl ParcelLookup {
    pub fn new(pool: PgPool) -> Self {
        ParcelLookup { pool }
    }

    pub async fn of_owner(&self, owner: &str) -> Vec<String> {
        let sql = "SELECT code FROM parcels WHERE owner = '".to_string() + owner + "'";
        sqlx::query_scalar(&sql).fetch_all(&self.pool).await.unwrap() // expect: sf-rs-sql
    }
}
