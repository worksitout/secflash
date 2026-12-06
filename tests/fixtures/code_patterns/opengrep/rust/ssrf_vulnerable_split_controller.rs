// Sample for sf-rs-ssrf, first half of a two-file case: the request is read here and handed
// on. The address is fetched in ssrf_vulnerable_split_service.rs, where the line must be caught.
use axum::extract::Json;
use serde::Deserialize;

use crate::ssrf_vulnerable_split_service::fetch_preview;

#[derive(Deserialize)]
pub struct LinkCard {
    pub link: String,
}

pub async fn card(Json(card): Json<LinkCard>) -> String {
    fetch_preview(&card.link).await
}
