// Careful sample for own-fs-sql: values go in as parameters, a route value typed as a number,
// and a number read out of the query.
module Shop.Handlers

open Giraffe
open Microsoft.Data.SqlClient
open Npgsql.FSharp
open Dapper

let search : HttpHandler =
    fun next ctx ->
        let q = ctx.GetQueryStringValue "q" |> Result.defaultValue ""
        use cmd = new SqlCommand("SELECT * FROM products WHERE name LIKE @q", conn)
        cmd.Parameters.AddWithValue("@q", q) |> ignore
        json (cmd.ExecuteReader()) next ctx

let byOwner : HttpHandler =
    fun next ctx ->
        task {
            let owner = ctx.Request.Query.["owner"].ToString()
            let! rows =
                connStr
                |> Sql.connect
                |> Sql.query "SELECT * FROM orders WHERE owner = @owner"
                |> Sql.parameters [ "@owner", Sql.text owner ]
                |> Sql.executeAsync (fun read -> read.string "id")
            return! json rows next ctx
        }

let routes =
    choose [
        routef "/product/%i" (fun id -> fun next ctx ->
            let rows = conn.Query<Product>("SELECT * FROM products WHERE id = " + string id)
            json rows next ctx)
        route "/page" >=> fun next ctx ->
            let page = int (ctx.Request.Query.["page"].ToString())
            let rows = conn.Query<Product>(sprintf "SELECT * FROM products OFFSET %d" page)
            json rows next ctx
    ]
