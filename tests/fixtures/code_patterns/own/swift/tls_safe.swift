// Sample for own-swift-tls-off: must not be caught. Full verification, a switch only a debug
// build has, and a delegate that checks the certificate before it trusts it.
import AsyncHTTPClient
import Foundation
import NIOSSL
import Vapor

func makeClient() -> HTTPClient {
    var tls = TLSConfiguration.makeClientConfiguration()
    tls.certificateVerification = .fullVerification
    return HTTPClient(eventLoopGroupProvider: .singleton, configuration: .init(tlsConfiguration: tls))
}

func devConfiguration() -> TLSConfiguration {
    var tls = TLSConfiguration.makeClientConfiguration()
    #if DEBUG
    tls.certificateVerification = .none
    #endif
    return tls
}

final class CheckingDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
