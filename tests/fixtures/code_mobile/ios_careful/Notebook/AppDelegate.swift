// Sample for the iOS rules, the careful twin: the link's address checked against a list, an
// invite code on the clipboard, a password copied local-only with an expiry, objects read back
// with the secure-coding form. Written for SecFlash's tests.
import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    var help: HelpViewController?
    let allowedHosts: Set<String> = ["help.example.com"]

    func application(_ app: UIApplication, open url: URL,
                     options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let page = parts?.queryItems?.first(where: { $0.name == "page" })?.value ?? ""
        guard let target = URL(string: page), let host = target.host, allowedHosts.contains(host)
        else { return false }
        help?.webView.load(URLRequest(url: target))
        return true
    }

    func share(inviteCode: String, password: String) {
        UIPasteboard.general.string = inviteCode
        UIPasteboard.general.setItems([["public.plain-text": password]],
                                      options: [.localOnly: true, .expirationDate: Date()])
    }

    func restore(from address: URL, cache: String) throws {
        URLSession.shared.dataTask(with: address) { data, _, _ in
            guard let data = data else { return }
            let note = try? NSKeyedUnarchiver.unarchivedObject(ofClass: NSString.self, from: data)
            print(note as Any)
        }.resume()
        let local = NSKeyedUnarchiver.unarchiveObject(withFile: cache)
        print(local as Any)
    }
}
