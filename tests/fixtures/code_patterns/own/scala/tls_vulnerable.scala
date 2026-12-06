// Sample for own-scala-tls-off (javax.net.ssl): must be caught on the marked lines. A trust
// manager that accepts every certificate and a host name check that accepts every host.
package http

import java.security.cert.X509Certificate
import javax.net.ssl.{HostnameVerifier, HttpsURLConnection, SSLSession, X509TrustManager}

object TrustAll extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {} // expect: own-scala-tls-off
  def getAcceptedIssuers: Array[X509Certificate] = Array.empty
}

object AnyHost extends HostnameVerifier {
  def verify(hostname: String, session: SSLSession): Boolean = true // expect: own-scala-tls-off
}

object Setup {
  HttpsURLConnection.setDefaultHostnameVerifier((host, session) => true) // expect: own-scala-tls-off
}
