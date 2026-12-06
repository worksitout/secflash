// Sample for sf-rs-redirect, second half of a two-file case: nothing here reads a request. The
// address comes from redirect_vulnerable_split_controller.rs, and the marked line must be caught.
use axum::response::Redirect;

pub fn back_to(to: &str) -> Redirect {
    Redirect::temporary(to) // expect: sf-rs-redirect
}
