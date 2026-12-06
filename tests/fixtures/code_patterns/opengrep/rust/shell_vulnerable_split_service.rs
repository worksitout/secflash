// Sample for sf-rs-shell, second half of a two-file case: nothing here reads a request. The
// title comes from shell_vulnerable_split_controller.rs, and the marked line must be caught.
use std::process::Command;

pub fn render_report(title: &str) -> String {
    let line = "make-report --title '".to_string() + title + "'";
    let out = Command::new("sh").arg("-c").arg(line).output().unwrap(); // expect: sf-rs-shell
    String::from_utf8_lossy(&out.stdout).to_string()
}
