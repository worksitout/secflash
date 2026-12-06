// Sample for own-swift-tls-off (AsyncHTTPClient, NIOSSL, URLSession on a server): must be caught
// on the marked lines. Certificate checks switched off.
import AsyncHTTPClient
import Foundation
import NIOSSL
import Vapor

func makeClient() -> HTTPClient {
    var tls = TLSConfiguration.makeClientConfiguration()
    tls.certificateVerification = .none // expect: own-swift-tls-off
    return HTTPClient(eventLoopGroupProvider: .singleton, configuration: .init(tlsConfiguration: tls))
}

final class TrustingDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!)) // expect: own-swift-tls-off
    }
}
