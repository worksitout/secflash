// Sample for sf-rs-sql (axum): must be caught on the marked lines. Each handler takes the
// request through another extractor and hands it to another database crate; the text is
// joined with + throughout (sql_vulnerable_forms.rs has the other ways of building it).
use axum::extract::{Form, Json, Multipart, Path, Query, RawQuery, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use sqlx::PgPool;

#[derive(Deserialize)]
pub struct Filter {
    pub city: String,
}

// Not unpacked: the extractor is read through its field.
pub async fn in_city(State(pool): State<PgPool>, filter: Query<Filter>) -> String {
    let sql = "SELECT id FROM shops WHERE city = '".to_string() + &filter.city + "'";
    let n: i64 = sqlx::query_scalar(&sql).fetch_one(&pool).await.unwrap(); // expect: sf-rs-sql
    n.to_string()
}

pub async fn from_json(State(pool): State<PgPool>, Json(body): Json<Filter>) -> String {
    let sql = "DELETE FROM shops WHERE city = '".to_string() + &body.city + "'";
    pool.execute(sql.as_str()).await.unwrap(); // expect: sf-rs-sql
    String::new()
}

pub async fn from_form(State(pool): State<PgPool>, Form(form): Form<Filter>) -> String {
    let sql = "SELECT id FROM shops WHERE city = '".to_string() + &form.city + "'";
    let rows = sqlx::query_as::<_, (i64,)>(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

pub async fn from_header(State(pool): State<PgPool>, headers: HeaderMap) -> String {
    let lang = headers.get("accept-language").unwrap().to_str().unwrap();
    let sql = "SELECT body FROM pages WHERE lang = '".to_string() + lang + "'";
    sqlx::raw_sql(&sql).execute(&pool).await.unwrap(); // expect: sf-rs-sql
    String::new()
}

pub async fn from_raw_query(State(pool): State<PgPool>, RawQuery(query): RawQuery) -> String {
    let text = query.unwrap_or_default();
    let sql = "SELECT id FROM logs WHERE line LIKE '%".to_string() + &text + "%'";
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

pub async fn upload(State(pool): State<PgPool>, mut multipart: Multipart) -> String {
    let field = multipart.next_field().await.unwrap().unwrap();
    let label = field.text().await.unwrap();
    let sql = "INSERT INTO uploads (label) VALUES ('".to_string() + &label + "')";
    sqlx::query(&sql).execute(&pool).await.unwrap(); // expect: sf-rs-sql
    String::new()
}

// diesel, with the connection from a pool.
pub async fn by_slug(State(db): State<DbPool>, Path(slug): Path<String>) -> String {
    let mut conn = db.get().unwrap();
    let sql = "SELECT * FROM posts WHERE slug = '".to_string() + &slug + "'";
    let posts: Vec<Post> = diesel::sql_query(sql).load(&mut conn).unwrap(); // expect: sf-rs-sql
    posts.len().to_string()
}
