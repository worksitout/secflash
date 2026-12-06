// Sample for sf-rs-path: must stay quiet. Only the file's own name is kept, the full path is
// checked to stay inside the folder, the name is a number, Rocket's PathBuf guard refuses "..",
// or what the request sends is only the content written to a fixed file.
use std::fs;
use std::path::{Path as FsPath, PathBuf};

use axum::extract::{Path, Query};
use rocket::fs::NamedFile;
use rocket::get;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Doc {
    pub name: String,
    pub body: String,
}

pub async fn by_file_name(Query(doc): Query<Doc>) -> String {
    let own = std::path::Path::new(&doc.name).file_name().unwrap().to_owned();
    fs::read_to_string(FsPath::new("/srv/docs").join(own)).unwrap_or_default()
}

pub async fn checked(Query(doc): Query<Doc>) -> String {
    let base = FsPath::new("/srv/docs").canonicalize().unwrap();
    let full = base.join(&doc.name).canonicalize().unwrap();
    if !full.starts_with(&base) {
        return String::new();
    }
    fs::read_to_string(&full).unwrap_or_default()
}

pub async fn by_number(Path(id): Path<u64>) -> String {
    fs::read_to_string(format!("/srv/invoices/{}.pdf", id)).unwrap_or_default()
}

pub async fn content_only(Query(doc): Query<Doc>) -> String {
    fs::write("/srv/notes/latest.txt", &doc.body).unwrap();
    String::new()
}

#[get("/static/<file..>")]
async fn files(file: PathBuf) -> Option<NamedFile> {
    NamedFile::open(FsPath::new("static/").join(file)).await.ok()
}
