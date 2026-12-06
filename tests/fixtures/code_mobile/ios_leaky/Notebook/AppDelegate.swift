// Sample for the iOS rules: a link into the app whose query opens a page, a token put on the
// clipboard, objects from the network unarchived as they come. Written for SecFlash's tests.
import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    var help: HelpViewController?

    func application(_ app: UIApplication, open url: URL,
                     options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let page = parts?.queryItems?.first(where: { $0.name == "page" })?.value ?? ""
        help?.webView.load(URLRequest(url: URL(string: page)!))
        return true
    }

    func share(apiToken: String) {
        UIPasteboard.general.string = apiToken
    }

    func restore(from address: URL) {
        URLSession.shared.dataTask(with: address) { data, _, _ in
            guard let data = data else { return }
            let saved = NSKeyedUnarchiver.unarchiveObject(with: data)
            print(saved as Any)
        }.resume()
    }
}
