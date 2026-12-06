// Sample for sf-rs-path, second half of a two-file case: nothing here reads a request. The name
// comes from path_vulnerable_split_controller.rs, and the marked line must be caught.
use std::fs;

pub fn load_theme(name: &str) -> String {
    let file = "themes/".to_string() + name + ".css";
    fs::read_to_string(file).unwrap_or_default() // expect: sf-rs-path
}
