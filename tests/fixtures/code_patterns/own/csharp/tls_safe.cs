// Careful version: the callback looks at the errors, or the switch only runs in development.
using System.Net;
using System.Net.Http;
using System.Net.Security;

namespace Shop.Clients
{
    public class CarefulClient
    {
        // ServerCertificateCustomValidationCallback = (m, c, ch, e) => true would accept anything.
        private const string Note = "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;";

        public HttpClient Build(IWebHostEnvironment env)
        {
            var handler = new HttpClientHandler();
            handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) =>
                errors == SslPolicyErrors.None;
            handler.ServerCertificateCustomValidationCallback = CheckPinned;
            if (env.IsDevelopment())
            {
                handler.ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }
            return new HttpClient(handler);
        }

        public HttpClient BuildLive(IWebHostEnvironment env)
        {
            var handler = new HttpClientHandler();
            if (env.IsProduction())
            {
                handler.CheckCertificateRevocationList = true;
            }
            else
            {
                handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
            }
#if DEBUG
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
#endif
            return new HttpClient(handler);
        }

        private static bool CheckPinned(HttpRequestMessage m, object cert, object chain, SslPolicyErrors errors)
        {
            return errors == SslPolicyErrors.None && Pins.Matches(cert);
        }
    }
}
