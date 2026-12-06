// Sample for sf-rs-shell: must stay quiet. A fixed program with its arguments in a list (no
// shell reads them), a shell with fixed text only, a number, and a program picked from a list.
use std::process::Command;

use axum::extract::{Path, Query};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Ping {
    pub host: String,
    pub count: String,
    pub tool: String,
}

const TOOLS: [&str; 2] = ["dig", "whois"];

pub async fn ping(Query(p): Query<Ping>) -> String {
    let out = Command::new("ping").arg("-c").arg("1").arg(&p.host).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub async fn log(Query(p): Query<Ping>) -> String {
    let out = Command::new("git").args(["log", "--oneline", "--author", p.host.as_str()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub async fn uptime(Path(_id): Path<String>) -> String {
    let out = Command::new("sh").arg("-c").arg("uptime").output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub async fn counted(Query(p): Query<Ping>) -> String {
    let n = p.count.parse::<u32>().unwrap_or(1);
    let out = Command::new("sh").arg("-c").arg("ping -c ".to_string() + &n.to_string() + " localhost").output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub async fn listed(Query(p): Query<Ping>) -> String {
    let tool = p.tool;
    if !TOOLS.contains(&tool.as_str()) {
        return String::new();
    }
    let out = Command::new(&tool).arg("example.com").output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}
