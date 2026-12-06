// Sample for the Grails rules: must be caught on the marked lines. Request parameters followed
// into a shell command, code run from text, a file path, a redirect and a page sent as HTML.
package shop

class ToolsController {

    def ping() {
        def host = params.host
        def out = ["sh", "-c", "ping -c 1 ${host}"].execute().text // expect: own-groovy-shell
        render(text: out, contentType: "text/plain")
    }

    def calc() {
        def expr = params.expr
        def result = new GroovyShell().evaluate(expr) // expect: own-groovy-eval
        render(text: "${result}", contentType: "text/plain")
    }

    def download() {
        def name = params.file
        def file = new File("/var/shop/files/" + name) // expect: own-groovy-path
        render(file: file, fileName: "download.bin")
    }

    def back() {
        redirect(url: params.next) // expect: own-groovy-redirect
    }

    def hello() {
        render "<h1>Hello ${params.name}</h1>" // expect: own-groovy-xss
    }
}
