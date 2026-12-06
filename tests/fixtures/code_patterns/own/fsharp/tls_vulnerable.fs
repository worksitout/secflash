// Sample for own-fs-tls-off: must be caught on the marked lines. Certificate checks replaced by
// ones that accept any certificate.
module Http.Client

open System.Net
open System.Net.Http
open System.Net.Security

let makeClient () =
    let handler = new HttpClientHandler()
    handler.ServerCertificateCustomValidationCallback <- (fun _ _ _ _ -> true) // expect: own-fs-tls-off
    new HttpClient(handler)

let legacy () =
    ServicePointManager.ServerCertificateValidationCallback <- RemoteCertificateValidationCallback(fun _ _ _ _ -> true) // expect: own-fs-tls-off
    new HttpClientHandler(ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator) // expect: own-fs-tls-off
