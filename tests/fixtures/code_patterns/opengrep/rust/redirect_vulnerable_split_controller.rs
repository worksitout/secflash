// Sample for sf-rs-redirect, first half of a two-file case: the request is read here and handed
// on. The redirect is made in redirect_vulnerable_split_service.rs, where the line must be
// caught.
use axum::extract::Query;
use axum::response::Redirect;
use serde::Deserialize;

use crate::redirect_vulnerable_split_service::back_to;

#[derive(Deserialize)]
pub struct Back {
    pub to: String,
}

pub async fn logout(Query(back): Query<Back>) -> Redirect {
    back_to(&back.to)
}
