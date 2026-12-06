// Sample for own-scala-tls-off: must not be caught. A trust manager that hands the check to the
// system's, and a host name check that compares the host.
package http

import java.security.cert.X509Certificate
import javax.net.ssl.{HostnameVerifier, SSLSession, X509TrustManager}

class Pinned(system: X509TrustManager) extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit =
    system.checkClientTrusted(chain, authType)
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit =
    system.checkServerTrusted(chain, authType)
  def getAcceptedIssuers: Array[X509Certificate] = system.getAcceptedIssuers
}

object OneHost extends HostnameVerifier {
  def verify(hostname: String, session: SSLSession): Boolean = hostname == "api.shop.example"
}
