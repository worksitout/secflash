// Sample for own-groovy-ssrf: must not be caught. The host is written in; the request value only
// fills the path or query.
class SafePreviewController {
    def item() {
        def json = new URL("https://api.shop.example/items/${params.id}").text
        render(text: json, contentType: "application/json")
    }

    def search() {
        def address = "https://search.shop.example/?q=${params.q}"
        render(text: address.toURL().text, contentType: "application/json")
    }

    // The app's own service address from its settings, the value in the path or query.
    def species() {
        def url = grailsApplication.config.speciesServiceUrl + "/search?q=" + params.q
        url += "&page=${params.page}"
        def conn = new URL(url).openConnection()
        render(text: conn.inputStream.text, contentType: "application/json")
    }

    def taxon() {
        def json = new URL("${grailsApplication.config.taxonUrl}/name/${params.name}").text
        render(text: json, contentType: "application/json")
    }
}
