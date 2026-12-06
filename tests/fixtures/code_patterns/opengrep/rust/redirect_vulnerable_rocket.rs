// Sample for sf-rs-redirect (Rocket): must be caught on the marked lines.
use rocket::get;
use rocket::response::Redirect;

#[get("/leave?<to>")]
fn leave(to: String) -> Redirect {
    Redirect::found(to) // expect: sf-rs-redirect
}

#[get("/moved?<to>")]
fn moved(to: &str) -> Redirect {
    Redirect::moved(to.to_string()) // expect: sf-rs-redirect
}
