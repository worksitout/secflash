// Sample for own-fs-path (Giraffe, Falco): must be caught on the marked lines. A file name from
// the request reads any file the app can reach.
module Files.Handlers

open System.IO
open Giraffe
open Falco

let download : HttpHandler =
    fun next ctx ->
        let name = ctx.GetQueryStringValue "file" |> Result.defaultValue ""
        let bytes = File.ReadAllBytes(Path.Combine("uploads", name)) // expect: own-fs-path
        ctx.WriteBytesAsync bytes

let show : HttpHandler =
    fun ctx ->
        let route = Request.getRoute ctx
        let doc = route.GetString "doc"
        Response.ofPlainText (File.ReadAllText("docs/" + doc)) ctx // expect: own-fs-path
