// Sample for the iOS rules: a session delegate that takes any certificate, and SQL for the local
// cache pasted together from text. Written for SecFlash's tests.
import Foundation
import SQLite3

final class SyncClient: NSObject, URLSessionDelegate {
    var db: OpaquePointer?

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let trust = challenge.protectionSpace.serverTrust!
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func findNotes(titled title: String) {
        let sql = "SELECT body FROM notes WHERE title = '\(title)'"
        sqlite3_exec(db, sql, nil, nil, nil)
    }
}
