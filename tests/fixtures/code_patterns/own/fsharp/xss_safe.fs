// Careful sample for own-fs-xss: the view engine's encodedText, or text encoded first.
module Pages.Handlers

open System.Net
open Giraffe
open Giraffe.ViewEngine

let hello : HttpHandler =
    fun next ctx ->
        let name = ctx.TryGetQueryStringValue "name" |> Option.defaultValue "you"
        htmlString (sprintf "<h1>Hello %s</h1>" (WebUtility.HtmlEncode name)) next ctx

let bio (ctx: Microsoft.AspNetCore.Http.HttpContext) =
    let text = ctx.Request.Form.["bio"].ToString()
    div [] [ encodedText text; rawText "<hr>" ]
