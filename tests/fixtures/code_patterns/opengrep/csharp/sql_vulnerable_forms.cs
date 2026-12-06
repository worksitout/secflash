// Sample for sf-cs-sql: the ways C# builds a text. Every marked line must be caught. The value
// comes from the query string each time (the last few say otherwise) and only the way it is
// joined into the SQL changes, so a line that is missed names the form that is not followed.
using System.Data.SqlClient;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class StockController : Controller
    {
        private readonly SqlConnection _conn;

        public StockController(SqlConnection conn)
        {
            _conn = conn;
        }

        // "..." + x
        public IActionResult Joined()
        {
            var name = Request.Query["name"];
            var cmd = new SqlCommand("SELECT * FROM stock WHERE name = '" + name + "'", _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // $"...{x}"
        public IActionResult Interpolated()
        {
            var name = Request.Query["name"];
            var cmd = new SqlCommand($"SELECT * FROM stock WHERE name = '{name}'", _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // $@"...{x}" kept in a variable first
        public IActionResult Verbatim()
        {
            var name = Request.Query["name"];
            var sql = $@"SELECT *
                         FROM stock
                         WHERE name = '{name}'";
            var cmd = new SqlCommand(sql, _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // string.Format
        public IActionResult Formatted()
        {
            var name = Request.Query["name"];
            var sql = string.Format("SELECT * FROM stock WHERE name = '{0}'", name);
            var cmd = new SqlCommand(sql, _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // string.Concat
        public IActionResult Concatenated()
        {
            var name = Request.Query["name"];
            var sql = string.Concat("SELECT * FROM stock WHERE name = '", name, "'");
            var cmd = new SqlCommand(sql, _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // sql += x
        public IActionResult Grown()
        {
            var name = Request.Query["name"];
            var sql = "SELECT * FROM stock";
            sql += " WHERE name = '" + name + "'";
            var cmd = new SqlCommand(sql, _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // StringBuilder.Append
        public IActionResult Built()
        {
            var name = Request.Query["name"];
            var sql = new StringBuilder("SELECT * FROM stock WHERE name = '");
            sql.Append(name);
            sql.Append("'");
            var cmd = new SqlCommand(sql.ToString(), _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // StringBuilder.AppendFormat
        public IActionResult BuiltFormatted()
        {
            var name = Request.Query["name"];
            var sql = new StringBuilder("SELECT * FROM stock");
            sql.AppendFormat(" WHERE name = '{0}'", name);
            var cmd = new SqlCommand(sql.ToString(), _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // A parameter of the action, bound from the request by its name.
        public IActionResult ByParameter(string name)
        {
            var cmd = new SqlCommand("SELECT * FROM stock WHERE name = '" + name + "'", _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // A property hop: the action is handed a model and the text takes one of its properties.
        public IActionResult ByModel(StockFilter filter)
        {
            var cmd = new SqlCommand("SELECT * FROM stock WHERE name = '" + filter.Name + "'", _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        // async, with an await between reading the value and using it
        public async Task<IActionResult> Later()
        {
            var name = Request.Query["name"];
            await _conn.OpenAsync();
            var cmd = new SqlCommand($"SELECT * FROM stock WHERE name = '{name}'", _conn); // expect: sf-cs-sql
            return Ok(await cmd.ExecuteScalarAsync());
        }

        // async, the value itself is awaited: the request body read as text
        public async Task<IActionResult> FromBody()
        {
            using var reader = new StreamReader(Request.Body);
            var name = await reader.ReadToEndAsync();
            var cmd = new SqlCommand("SELECT * FROM stock WHERE name = '" + name + "'", _conn); // expect: sf-cs-sql
            return Ok(await cmd.ExecuteScalarAsync());
        }

        // Through a method of the same class: the request is read here, the SQL is built there.
        public IActionResult Handed()
        {
            var name = Request.Query["name"];
            return Ok(CountNamed(name));
        }

        private object CountNamed(string name)
        {
            var cmd = new SqlCommand("SELECT COUNT(*) FROM stock WHERE name = '" + name + "'", _conn); // expect: sf-cs-sql
            return cmd.ExecuteScalar();
        }

        // Through a method that hands the text back.
        public IActionResult Returned()
        {
            var cmd = new SqlCommand("SELECT * FROM stock" + Filter(Request.Query["name"]), _conn); // expect: sf-cs-sql
            return Ok(cmd.ExecuteScalar());
        }

        private static string Filter(string name)
        {
            return " WHERE name = '" + name + "'";
        }
    }

    public class StockFilter
    {
        public string Name { get; set; }
        public int Page { get; set; }
    }
}
