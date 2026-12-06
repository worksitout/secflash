// Sample for the iOS rules: a web view that reads files and offers pages from the network a
// bridge, and script built from what the user typed. Written for SecFlash's tests.
import UIKit
import WebKit

final class HelpViewController: UIViewController, WKScriptMessageHandler {
    let searchField = UITextField()
    var webView: WKWebView!

    override func viewDidLoad() {
        super.viewDidLoad()
        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
        config.userContentController.add(self, name: "native")
        webView = WKWebView(frame: view.bounds, configuration: config)
        webView.load(URLRequest(url: URL(string: "https://help.example.com/start")!))
    }

    func search() {
        let term = searchField.text ?? ""
        webView.evaluateJavaScript("runSearch('\(term)')")
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {}
}
