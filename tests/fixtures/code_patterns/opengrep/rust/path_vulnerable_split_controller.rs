// Sample for sf-rs-path, first half of a two-file case: the request is read here and handed
// on. The file is opened in path_vulnerable_split_service.rs, where the line must be caught.
use axum::extract::Path;

use crate::path_vulnerable_split_service::load_theme;

pub async fn theme(Path(name): Path<String>) -> String {
    load_theme(&name)
}
