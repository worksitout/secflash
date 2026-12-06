// Sample for the iOS rules, the careful twin: certificates checked before a credential is
// given, SQL with ? and bound values. Written for SecFlash's tests.
import Foundation
import SQLite3

final class SyncClient: NSObject, URLSessionDelegate {
    var db: OpaquePointer?
    let tableName = "notes"

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust,
              SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func findNotes(titled title: String) {
        var statement: OpaquePointer?
        sqlite3_prepare_v2(db, "SELECT body FROM notes WHERE title = ?", -1, &statement, nil)
        sqlite3_bind_text(statement, 1, title, -1, nil)
        sqlite3_exec(db, "DROP TABLE IF EXISTS \(tableName)", nil, nil, nil)
        let placeholders = Array(repeating: "?", count: 3).joined(separator: ",")
        sqlite3_exec(db, "DELETE FROM notes WHERE id IN (\(placeholders))", nil, nil, nil)
    }
}
