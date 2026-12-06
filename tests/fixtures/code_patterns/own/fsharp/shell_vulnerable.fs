// Sample for own-fs-shell (Giraffe): must be caught on the marked lines. A host name from the
// request becomes part of a command line.
module Tools.Handlers

open System.Diagnostics
open Giraffe

let ping : HttpHandler =
    fun next ctx ->
        match ctx.TryGetQueryStringValue "host" with
        | Some host ->
            Process.Start("/bin/sh", "-c \"ping -c 1 " + host + "\"") |> ignore // expect: own-fs-shell
            text "sent" next ctx
        | None -> RequestErrors.BAD_REQUEST "host" next ctx

let lookup : HttpHandler =
    fun next ctx ->
        let psi = ProcessStartInfo("nslookup")
        psi.Arguments <- ctx.Request.Query.["name"].ToString() // expect: own-fs-shell
        Process.Start(psi) |> ignore
        text "ok" next ctx
