// Sample for the iOS rules, the careful twin: file access off, a bridge only for the bundled
// help pages, values handed over as JSON or numbers. Written for SecFlash's tests.
import UIKit
import WebKit

final class HelpViewController: UIViewController, WKScriptMessageHandler {
    let searchField = UITextField()
    var webView: WKWebView!

    override func viewDidLoad() {
        super.viewDidLoad()
        let config = WKWebViewConfiguration()
        config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")
        config.userContentController.add(self, name: "native")
        webView = WKWebView(frame: view.bounds, configuration: config)
        let page = Bundle.main.url(forResource: "help", withExtension: "html")!
        webView.loadFileURL(page, allowingReadAccessTo: page.deletingLastPathComponent())
        webView.loadHTMLString("<p>Loading</p>", baseURL: nil)
    }

    func search(progress: Int) {
        let encodedTerm = (try? JSONEncoder().encode(searchField.text ?? "")) ?? Data()
        webView.evaluateJavaScript("runSearch(\(String(decoding: encodedTerm, as: UTF8.self)))")
        webView.evaluateJavaScript("setProgress(\(progress))")
        let mode = "dark"
        webView.evaluateJavaScript("setMode('\(mode)')")
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {}
}
