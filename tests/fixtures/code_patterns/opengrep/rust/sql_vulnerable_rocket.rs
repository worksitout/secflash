// Sample for sf-rs-sql (Rocket): must be caught on the marked lines. What a route function is
// handed (text from the path or the query, a form) reaches SQL text.
use rocket::form::Form;
use rocket::{get, post, FromForm, State};
use sqlx::SqlitePool;

#[derive(FromForm)]
pub struct Note {
    pub title: String,
}

#[get("/notes?<title>")]
async fn by_title(pool: &State<SqlitePool>, title: &str) -> String {
    let sql = "SELECT body FROM notes WHERE title = '".to_string() + title + "'";
    let rows = sqlx::query(&sql).fetch_all(pool.inner()).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

#[get("/tags/<tag>")]
async fn by_tag(pool: &State<SqlitePool>, tag: String) -> String {
    let sql = "SELECT id FROM notes WHERE tag = '".to_string() + &tag + "'";
    let rows = sqlx::query(&sql).fetch_all(pool.inner()).await.unwrap(); // expect: sf-rs-sql
    rows.len().to_string()
}

#[post("/notes", data = "<note>")]
async fn create(pool: &State<SqlitePool>, note: Form<Note>) -> String {
    let sql = "INSERT INTO notes (title) VALUES ('".to_string() + &note.title + "')";
    sqlx::query(&sql).execute(pool.inner()).await.unwrap(); // expect: sf-rs-sql
    String::new()
}
