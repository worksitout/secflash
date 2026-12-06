// Careful sample for own-fs-path: only the file's own name is kept, or the path is fixed.
module Files.Handlers

open System.IO
open Giraffe

let download : HttpHandler =
    fun next ctx ->
        let name = ctx.GetQueryStringValue "file" |> Result.defaultValue ""
        let bytes = File.ReadAllBytes(Path.Combine("uploads", Path.GetFileName name))
        ctx.WriteBytesAsync bytes

let readme : HttpHandler =
    fun next ctx -> text (File.ReadAllText("docs/readme.txt")) next ctx

let readBody : HttpHandler =
    fun next ctx ->
        task {
            use reader = new StreamReader(ctx.Request.Body, System.Text.Encoding.UTF8)
            let! body = reader.ReadToEndAsync()
            return! text body next ctx
        }
