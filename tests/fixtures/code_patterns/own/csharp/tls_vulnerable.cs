// Sample for the certificate rule: every way of accepting any certificate.
using System.Net;
using System.Net.Http;
using System.Net.Security;

namespace Shop.Clients
{
    public class PaymentClient
    {
        public HttpClient Build()
        {
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true // expect: own-cs-tls-off
            };
            return new HttpClient(handler);
        }

        public HttpClient BuildNamed()
        {
            var handler = new HttpClientHandler();
            handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // expect: own-cs-tls-off
            return new HttpClient(handler);
        }

        public void Legacy()
        {
            ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => { return true; }; // expect: own-cs-tls-off
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; }; // expect: own-cs-tls-off
            ServicePointManager.ServerCertificateValidationCallback = AcceptAll; // expect: own-cs-tls-off
        }

        private static bool AcceptAll(object sender, object cert, object chain, SslPolicyErrors errors)
        {
            return true;
        }

        public HttpClient BuildFromSetting(ClientOptions options)
        {
            var handler = new HttpClientHandler();
            if (options.IgnoreCertificateErrors)
            {
                handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; // expect: own-cs-tls-off-option
            }
            return new HttpClient(handler);
        }
    }
}
