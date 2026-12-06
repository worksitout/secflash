// Sample for sf-rs-shell (axum, actix-web): must be caught on the marked lines. Text handed to
// a shell, and a program picked by the request.
use std::process::Command;

use actix_web::{get, web, HttpResponse};
use axum::extract::{Path, Query};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Ping {
    pub host: String,
    pub tool: String,
}

pub async fn ping(Query(p): Query<Ping>) -> String {
    let out = Command::new("sh").arg("-c").arg("ping -c 1 ".to_string() + &p.host).output().unwrap(); // expect: sf-rs-shell
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub async fn lookup(Path(domain): Path<String>) -> String {
    let line = "nslookup ".to_string() + &domain;
    let out = tokio::process::Command::new("/bin/bash").args(["-c", line.as_str()]).output().await.unwrap(); // expect: sf-rs-shell
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub async fn run_tool(Query(p): Query<Ping>) -> String {
    let out = Command::new(&p.tool).arg("--version").output().unwrap(); // expect: sf-rs-shell
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[get("/archive/{name}")]
async fn archive(name: web::Path<String>) -> HttpResponse {
    let name = name.into_inner();
    let mut cmd = Command::new("cmd");
    cmd.arg("/C");
    cmd.arg("tar -czf backup.tgz ".to_string() + &name); // expect: sf-rs-shell
    cmd.status().unwrap();
    HttpResponse::Ok().finish()
}
