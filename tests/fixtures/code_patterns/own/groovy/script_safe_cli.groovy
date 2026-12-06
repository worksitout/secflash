#!/usr/bin/env groovy
// The same script with fixed commands and code, a count of its arguments, and a redirect to a
// fixed action.
if (args.size() < 1) {
    println "usage: report <name>"
}
"tar czf /tmp/report.tgz /var/reports".execute()
["tar", "czf", "/tmp/report.tgz", System.getenv("REPORT_DIR")].execute()
Eval.me("1 + 1")

class GoController {
    def go() {
        redirect url: "/home"
    }
}
static final String PLACEHOLDER_API_KEY = 'acme-no-credential'
