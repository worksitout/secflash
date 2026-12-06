// Sample for own-fs-xss (Giraffe and its view engine): must be caught on the marked lines.
// Request data sent as HTML without escaping.
module Pages.Handlers

open Giraffe
open Giraffe.ViewEngine

let hello : HttpHandler =
    fun next ctx ->
        let name = ctx.TryGetQueryStringValue "name" |> Option.defaultValue "you"
        htmlString (sprintf "<h1>Hello %s</h1>" name) next ctx // expect: own-fs-xss

let bio (ctx: Microsoft.AspNetCore.Http.HttpContext) =
    let text = ctx.Request.Form.["bio"].ToString()
    div [] [ rawText text ] // expect: own-fs-xss
