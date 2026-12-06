#!/usr/bin/env groovy
// An admin script that runs what it is given on the command line or in the environment, and a
// controller action that redirects without brackets.
def folder = System.getenv("REPORT_DIR")
"tar czf /tmp/report.tgz ${folder}".execute()  // expect: own-groovy-shell
Runtime.getRuntime().exec(args[0])  // expect: own-groovy-shell
def snippet = System.in.newReader().readLine()
Eval.me(snippet)  // expect: own-groovy-eval

class GoController {
    def go() {
        redirect url: params.next  // expect: own-groovy-redirect
    }
}
