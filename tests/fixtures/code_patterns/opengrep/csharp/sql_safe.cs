// Sample for sf-cs-sql: must stay quiet. Values are bound as parameters, handed to EF Core's
// interpolated calls, turned into numbers or ids, checked against a list, or used in LINQ.
using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Linq;
using System.Threading.Tasks;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers
{
    public class OrdersController : Controller
    {
        private static readonly HashSet<string> SortColumns = new HashSet<string> { "created", "total", "status" };
        private readonly ShopContext _db;
        private readonly SqlConnection _conn;

        // A command with a named parameter.
        public IActionResult ByCustomer(string customer)
        {
            var cmd = new SqlCommand("SELECT * FROM orders WHERE customer = @customer", _conn);
            cmd.Parameters.AddWithValue("@customer", customer);
            cmd.Parameters.Add(new SqlParameter("@status", Request.Query["status"].ToString()));
            return Ok(cmd.ExecuteScalar());
        }

        // EF Core's interpolated calls turn each {value} into a parameter.
        public async Task<IActionResult> Interpolated(string customer)
        {
            var a = _db.Orders.FromSqlInterpolated($"SELECT * FROM orders WHERE customer = {customer}").ToList();
            var b = _db.Orders.FromSql($"SELECT * FROM orders WHERE customer = {customer}").ToList();
            var c = _db.Database.SqlQuery<int>($"SELECT COUNT(*) FROM orders WHERE customer = {customer}").First();
            await _db.Database.ExecuteSqlAsync($"UPDATE orders SET seen = 1 WHERE customer = {customer}");
            await _db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM drafts WHERE customer = {customer}");
            return Ok(new { a, b, c });
        }

        // The raw calls with placeholders: the value travels beside the text.
        public IActionResult Placeholders(string customer)
        {
            var a = _db.Orders.FromSqlRaw("SELECT * FROM orders WHERE customer = {0}", customer).ToList();
            var named = new SqlParameter("customer", customer);
            var b = _db.Orders.FromSqlRaw("SELECT * FROM orders WHERE customer = @customer", named).ToList();
            _db.Database.ExecuteSqlRaw("UPDATE orders SET seen = 1 WHERE customer = {0}", customer);
            return Ok(new { a, b });
        }

        // Dapper with a named parameter and an object of values.
        public IActionResult WithDapper(string customer)
        {
            var rows = _conn.Query<Order>("SELECT * FROM orders WHERE customer = @customer", new { customer });
            _conn.Execute("UPDATE orders SET seen = 1 WHERE customer = @c", new { c = customer });
            return Ok(rows);
        }

        // Numbers, ids and dates: a parameter of that type, or the text parsed.
        public IActionResult ById(int id, Guid key, DateTime since, long after)
        {
            var one = new SqlCommand("SELECT * FROM orders WHERE id = " + id, _conn);
            var two = new SqlCommand($"SELECT * FROM orders WHERE pubkey = '{key}' AND created > '{since:o}'", _conn);
            var three = new SqlCommand("SELECT * FROM orders WHERE id > " + after, _conn);
            return Ok(new { one, two, three });
        }

        public IActionResult Parsed()
        {
            var page = int.Parse(Request.Query["page"]);
            var size = Convert.ToInt32(Request.Query["size"]);
            var shop = Guid.Parse(Request.Query["shop"]);
            var cmd = new SqlCommand($"SELECT * FROM orders WHERE shop = '{shop}' ORDER BY id OFFSET {page * size} ROWS", _conn);
            return Ok(cmd.ExecuteScalar());
        }

        public IActionResult Checked()
        {
            string raw = Request.Query["id"];
            if (!int.TryParse(raw, out var id))
            {
                return BadRequest();
            }
            var byNumber = new SqlCommand("SELECT * FROM orders WHERE id = " + id, _conn);
            return Ok(byNumber.ExecuteScalar());
        }

        // A column name can't be a parameter: it is checked against the app's own list.
        public IActionResult Sorted(string sort)
        {
            if (!SortColumns.Contains(sort))
            {
                sort = "created";
            }
            var rows = _db.Orders.FromSqlRaw("SELECT * FROM orders ORDER BY " + sort).ToList();
            return Ok(rows);
        }

        // LINQ: the value is compared, never text in the query.
        public IActionResult WithLinq(string customer, string status)
        {
            var rows = _db.Orders.Where(o => o.Customer == customer && o.Status == status).ToList();
            var first = _db.Orders.FirstOrDefault(o => o.Customer == customer);
            var again = _conn.Query<Order>("SELECT * FROM orders WHERE id = @id", new { id = first.Id });
            return Ok(new { rows, again });
        }

        // The app's own text, with nothing from the request in it.
        public IActionResult Fixed()
        {
            var table = "orders";
            var cmd = new SqlCommand("SELECT COUNT(*) FROM " + table, _conn);
            _db.Database.ExecuteSqlRaw("DELETE FROM drafts WHERE created < DATEADD(day, -30, GETDATE())");
            return Ok(cmd.ExecuteScalar());
        }
    }

    public class Order
    {
        public int Id { get; set; }
        public string Customer { get; set; }
        public string Status { get; set; }
    }
}
