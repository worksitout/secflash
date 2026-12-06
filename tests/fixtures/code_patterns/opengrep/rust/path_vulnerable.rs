// Sample for sf-rs-path (axum, actix-web, Rocket): must be caught on the marked lines. A file
// read, written, deleted or served under a name the request picked.
use std::fs;
use std::path::{Path as FsPath, PathBuf};

use actix_files::NamedFile;
use actix_web::{get, web, HttpRequest};
use axum::extract::{Multipart, Path, Query};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Doc {
    pub name: String,
}

pub async fn read_doc(Query(doc): Query<Doc>) -> String {
    let full = FsPath::new("/srv/docs").join(&doc.name);
    fs::read_to_string(&full).unwrap_or_default() // expect: sf-rs-path
}

pub async fn remove(Path(name): Path<String>) -> String {
    let mut target = PathBuf::from("/srv/uploads");
    target.push(&name);
    std::fs::remove_file(target).unwrap(); // expect: sf-rs-path
    String::new()
}

pub async fn save(mut multipart: Multipart) -> String {
    let field = multipart.next_field().await.unwrap().unwrap();
    let name = field.file_name().unwrap().to_string();
    let data = field.bytes().await.unwrap();
    tokio::fs::write("/srv/uploads/".to_string() + &name, &data).await.unwrap(); // expect: sf-rs-path
    String::new()
}

pub async fn open(Query(doc): Query<Doc>) -> String {
    let file = tokio::fs::File::open("/srv/docs/".to_string() + &doc.name).await.unwrap(); // expect: sf-rs-path
    drop(file);
    String::new()
}

#[get("/files/{name}")]
async fn serve(name: web::Path<String>) -> std::io::Result<NamedFile> {
    NamedFile::open(FsPath::new("static").join(name.into_inner())) // expect: sf-rs-path
}

#[get("/raw")]
async fn raw(req: HttpRequest) -> String {
    let wanted = req.query_string().to_string();
    let mut file = std::fs::OpenOptions::new().read(true).open(&wanted).unwrap(); // expect: sf-rs-path
    let mut text = String::new();
    std::io::Read::read_to_string(&mut file, &mut text).unwrap();
    text
}
