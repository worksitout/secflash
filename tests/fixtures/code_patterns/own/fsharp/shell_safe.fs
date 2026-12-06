// Careful sample for own-fs-shell: a fixed command, and a number read out of the request.
module Tools.Handlers

open System.Diagnostics
open Giraffe

let ping : HttpHandler =
    fun next ctx ->
        Process.Start("ping", "-c 1 localhost") |> ignore
        text "sent" next ctx

let wait : HttpHandler =
    fun next ctx ->
        let seconds = int (ctx.Request.Query.["s"].ToString())
        Process.Start("sleep", string seconds) |> ignore
        text "ok" next ctx
