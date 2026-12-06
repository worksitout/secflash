// Sample for sf-cs-sql: must stay quiet, because no request data reaches these texts. It is not
// called a safe sample: each line joins a value into SQL, which our own line rule (own-cs-sql)
// reports by design, since it cannot see where a value comes from. The rule that follows data
// can, and has nothing to say here.
using System.Data.SqlClient;
using System.Linq;
using Dapper;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class RefundsController : Controller
    {
        private readonly ShopContext _db;
        private readonly SqlConnection _conn;

        // The text was checked to be a number before it is joined in.
        public IActionResult Checked()
        {
            string raw = Request.Query["id"];
            if (!int.TryParse(raw, out var id))
            {
                return BadRequest();
            }
            var cmd = new SqlCommand("SELECT * FROM refunds WHERE id = " + raw, _conn);
            return Ok(cmd.ExecuteScalar());
        }

        // A number that may be missing is still a number.
        public IActionResult After(long? after)
        {
            var rows = _conn.Query<int>("SELECT id FROM refunds WHERE id > " + after);
            return Ok(rows);
        }

        // A number handed to EF Core's raw call.
        public IActionResult Page(int page)
        {
            var rows = _db.Refunds.FromSqlRaw("SELECT * FROM refunds ORDER BY id OFFSET " + page * 20 + " ROWS");
            return Ok(rows.ToList());
        }

        // A record looked up with LINQ: what it holds is stored data, not this request.
        public IActionResult ForOrder(string reference)
        {
            var order = _db.Orders.FirstOrDefault(o => o.Reference == reference);
            var rows = _conn.Query<int>("SELECT id FROM refunds WHERE order_id = " + order.Id);
            return Ok(rows);
        }
    }

    // Not a controller: nothing outside the app calls this, and no file hands it request data.
    public class NightlyTotals
    {
        private readonly SqlConnection _conn;

        public object Run(string table, string month)
        {
            var cmd = new SqlCommand("SELECT COUNT(*) FROM " + table + " WHERE month = '" + month + "'", _conn);
            return cmd.ExecuteScalar();
        }
    }
}
