# Sample for sf-r-shell across files, the helper that shell_unreached_split_controller.R hands the
# request's title to. Opengrep 2.0.0 follows R into a function of the app's own in the same file,
# but not into another file (server runs of 2026-11-25), so nothing is expected here.
make_report <- function(title) {
  system(paste0("make-report --title '", title, "'"), intern = TRUE)
}
