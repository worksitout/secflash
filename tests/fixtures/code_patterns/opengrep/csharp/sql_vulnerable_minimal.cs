// Sample for sf-cs-sql (ASP.NET Core minimal APIs): must be caught on the marked lines. The
// handlers are lambdas: one expression, a block, and an async block that reads the form.
using System.Data.SqlClient;
using System.Linq;
using Dapper;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/items", (string sort, SqlConnection conn) =>
    conn.Query("SELECT * FROM items ORDER BY " + sort)); // expect: sf-cs-sql

app.MapGet("/tags/{tag}", (string tag, ShopContext db) =>
{
    var sql = $"SELECT * FROM items WHERE tag = '{tag}'";
    return db.Items.FromSqlRaw(sql).ToList(); // expect: sf-cs-sql
});

app.MapPost("/items/find", async (HttpRequest request, SqlConnection conn) =>
{
    var form = await request.ReadFormAsync();
    var name = form["name"].ToString();
    return await conn.QueryAsync("SELECT * FROM items WHERE name = '" + name + "'"); // expect: sf-cs-sql
});

app.MapDelete("/items", async (HttpContext context, SqlConnection conn) =>
{
    var owner = context.Request.Query["owner"];
    await conn.ExecuteAsync($"DELETE FROM items WHERE owner = '{owner}'"); // expect: sf-cs-sql
});

app.Run();
