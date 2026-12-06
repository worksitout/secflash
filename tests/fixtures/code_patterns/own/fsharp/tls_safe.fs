// Careful sample for own-fs-tls-off: the callback checks the certificate.
module Http.Client

open System.Net.Http
open System.Net.Security

let makeClient () =
    let handler = new HttpClientHandler()
    handler.ServerCertificateCustomValidationCallback <- (fun _ _ _ errors -> errors = SslPolicyErrors.None)
    new HttpClient(handler)
