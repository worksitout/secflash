// Sample for sf-rs-sql (actix-web): must be caught on the marked lines. The request comes in
// through web:: extractors and through HttpRequest; rusqlite, tokio-postgres and mysql run it.
use actix_web::{get, post, web, HttpRequest, HttpResponse};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Lookup {
    pub email: String,
}

#[get("/users")]
async fn by_email(conn: web::Data<Mutex<rusqlite::Connection>>, web::Query(q): web::Query<Lookup>) -> HttpResponse {
    let conn = conn.lock().unwrap();
    let sql = "SELECT id FROM users WHERE email = '".to_string() + &q.email + "'";
    let id: i64 = conn.query_row(&sql, [], |row| row.get(0)).unwrap(); // expect: sf-rs-sql
    HttpResponse::Ok().body(id.to_string())
}

#[get("/users/{name}")]
async fn by_name(client: web::Data<tokio_postgres::Client>, name: web::Path<String>) -> HttpResponse {
    let name = name.into_inner();
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &name + "'";
    let rows = client.query(&sql, &[]).await.unwrap(); // expect: sf-rs-sql
    HttpResponse::Ok().body(rows.len().to_string())
}

#[post("/users/delete")]
async fn remove(pool: web::Data<mysql::Pool>, web::Form(form): web::Form<Lookup>) -> HttpResponse {
    let mut conn = pool.get_conn().unwrap();
    let sql = "DELETE FROM users WHERE email = '".to_string() + &form.email + "'";
    conn.query_drop(sql).unwrap(); // expect: sf-rs-sql
    HttpResponse::Ok().finish()
}

#[post("/users/find")]
async fn find(client: web::Data<tokio_postgres::Client>, body: web::Json<Lookup>) -> HttpResponse {
    let sql = "SELECT id FROM users WHERE email = '".to_string() + &body.email + "'";
    client.batch_execute(&sql).await.unwrap(); // expect: sf-rs-sql
    HttpResponse::Ok().finish()
}

#[get("/teams/{team}")]
async fn team(req: HttpRequest, client: web::Data<tokio_postgres::Client>) -> HttpResponse {
    let team = req.match_info().get("team").unwrap_or("");
    let sql = "SELECT id FROM teams WHERE slug = '".to_string() + team + "'";
    client.simple_query(&sql).await.unwrap(); // expect: sf-rs-sql
    HttpResponse::Ok().finish()
}

#[get("/search")]
async fn search(req: HttpRequest, db: web::Data<Mutex<rusqlite::Connection>>) -> HttpResponse {
    let raw = req.query_string();
    let sql = "SELECT id FROM pages WHERE body LIKE '%".to_string() + raw + "%'";
    let conn = db.lock().unwrap();
    conn.execute(&sql, []).unwrap(); // expect: sf-rs-sql
    HttpResponse::Ok().finish()
}
