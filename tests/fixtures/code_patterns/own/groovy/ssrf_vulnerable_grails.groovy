// Sample for own-groovy-ssrf: must be caught on the marked lines. A request value used as the
// address the server fetches.
class PreviewController {
    def fetch() {
        def page = new URL(params.url).text // expect: own-groovy-ssrf
        render(text: page.size(), contentType: "text/plain")
    }

    def hook() {
        def target = params.callback
        def answer = target.toURL().getText() // expect: own-groovy-ssrf
        render(text: answer.size(), contentType: "text/plain")
    }
}
