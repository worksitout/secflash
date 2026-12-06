// Sample for sf-rs-shell, first half of a two-file case: the request is read here and handed
// on. The command is built in shell_vulnerable_split_service.rs, where the line must be caught.
use axum::extract::Query;
use serde::Deserialize;

use crate::shell_vulnerable_split_service::render_report;

#[derive(Deserialize)]
pub struct ReportAsk {
    pub title: String,
}

pub async fn report(Query(ask): Query<ReportAsk>) -> String {
    render_report(&ask.title)
}
