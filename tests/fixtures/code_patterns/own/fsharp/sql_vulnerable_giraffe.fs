// Sample for own-fs-sql (Giraffe, Falco, Npgsql.FSharp, Dapper): must be caught on the marked
// lines. Query values and route values pasted into SQL text.
module Shop.Handlers

open Giraffe
open Microsoft.Data.SqlClient
open Npgsql.FSharp
open Dapper

let search : HttpHandler =
    fun next ctx ->
        let q = ctx.GetQueryStringValue "q" |> Result.defaultValue ""
        let sql = sprintf "SELECT * FROM products WHERE name LIKE '%%%s%%'" q
        use cmd = new SqlCommand(sql, conn) // expect: own-fs-sql
        json (cmd.ExecuteReader()) next ctx

let byOwner : HttpHandler =
    fun next ctx ->
        task {
            let owner = ctx.Request.Query.["owner"].ToString()
            let! rows =
                connStr
                |> Sql.connect
                |> Sql.query $"SELECT * FROM orders WHERE owner = '{owner}'" // expect: own-fs-sql
                |> Sql.executeAsync (fun read -> read.string "id")
            return! json rows next ctx
        }

let routes =
    choose [
        routef "/tag/%s" (fun tag -> fun next ctx ->
            let rows = conn.Query<Product>("SELECT * FROM products WHERE tag = '" + tag + "'") // expect: own-fs-sql
            json rows next ctx)
    ]
