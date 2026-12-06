// Sample for sf-rs-xss, second half of a two-file case: nothing here reads a request. The text
// comes from xss_vulnerable_split_controller.rs, and the marked line must be caught.
use axum::response::Html;

pub fn search_page(q: &str) -> Html<String> {
    let page = "<p>Results for ".to_string() + q + "</p>";
    Html(page) // expect: sf-rs-xss
}
