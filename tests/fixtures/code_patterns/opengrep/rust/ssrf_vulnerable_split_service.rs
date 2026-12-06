// Sample for sf-rs-ssrf, second half of a two-file case: nothing here reads a request. The
// address comes from ssrf_vulnerable_split_controller.rs, and the marked line must be caught.
pub async fn fetch_preview(link: &str) -> String {
    let page = reqwest::get(link).await.unwrap(); // expect: sf-rs-ssrf
    page.text().await.unwrap_or_default()
}
