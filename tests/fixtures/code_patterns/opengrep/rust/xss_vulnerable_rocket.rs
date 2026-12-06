// Sample for sf-rs-xss (Rocket): must be caught on the marked line.
use rocket::get;
use rocket::response::content::RawHtml;

#[get("/yo?<name>")]
fn yo(name: &str) -> RawHtml<String> {
    let page = "<p>Yo ".to_string() + name + "</p>";
    RawHtml(page) // expect: sf-rs-xss
}
