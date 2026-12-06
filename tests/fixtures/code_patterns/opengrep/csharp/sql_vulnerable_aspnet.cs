// Sample for sf-cs-sql (ASP.NET Core: MVC, Web API, Razor Pages, EF Core, Dapper, ADO.NET):
// must be caught on the marked lines. Each action takes the request in another way and hands
// the text to another call.
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Linq;
using System.Threading.Tasks;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers
{
    public class MembersController : Controller
    {
        private readonly ShopContext _db;
        private readonly SqlConnection _conn;

        // An action's parameter into EF Core's raw query.
        [HttpGet]
        public IActionResult Search(string name)
        {
            var found = _db.Members.FromSqlRaw("SELECT * FROM members WHERE name = '" + name + "'"); // expect: sf-cs-sql
            return Ok(found.ToList());
        }

        // The same raw call with a $"..." text: EF Core sends it as it is.
        [HttpGet]
        public IActionResult ByCity(string city)
        {
            var found = _db.Members.FromSqlRaw($"SELECT * FROM members WHERE city = '{city}'"); // expect: sf-cs-sql
            return Ok(found.ToList());
        }

        // A posted form field into a raw command, awaited.
        [HttpPost]
        public async Task<IActionResult> Rename()
        {
            string title = Request.Form["title"];
            var sql = "UPDATE members SET title = '" + title + "' WHERE id = 1";
            await _db.Database.ExecuteSqlRawAsync(sql); // expect: sf-cs-sql
            return NoContent();
        }

        // A header into a raw scalar query.
        [HttpGet]
        public IActionResult CountForTenant()
        {
            var tenant = HttpContext.Request.Headers["X-Tenant"].ToString();
            var counts = _db.Database.SqlQueryRaw<int>("SELECT COUNT(*) FROM members WHERE tenant = '" + tenant + "'"); // expect: sf-cs-sql
            return Ok(counts.First());
        }

        // The first value of a query key: FirstOrDefault() here is no database lookup.
        [HttpGet]
        public IActionResult ByBadge()
        {
            var badge = Request.Query["badge"].FirstOrDefault();
            var found = _db.Members.FromSqlRaw("SELECT * FROM members WHERE badge = '" + badge + "'"); // expect: sf-cs-sql
            return Ok(found.ToList());
        }

        // A cookie into a command's text.
        [HttpGet]
        public IActionResult Sorted()
        {
            var column = Request.Cookies["sort"];
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT * FROM members ORDER BY " + column; // expect: sf-cs-sql
            return Ok(cmd.ExecuteReader().HasRows);
        }

        // A route value into Dapper.
        [HttpGet("members/in/{team}")]
        public IActionResult InTeam()
        {
            var team = Request.RouteValues["team"];
            var rows = _conn.Query<Member>("SELECT * FROM members WHERE team = '" + team + "'"); // expect: sf-cs-sql
            return Ok(rows);
        }

        // A model from the body into Dapper, awaited.
        [HttpPost]
        public async Task<IActionResult> Remove([FromBody] RemoveMembers ask)
        {
            await _conn.ExecuteAsync($"DELETE FROM members WHERE email LIKE '%{ask.Domain}'"); // expect: sf-cs-sql
            return NoContent();
        }

        // EF Core 2's FromSql took plain text; a text built first is not the safe $"..." form.
        [HttpGet]
        public IActionResult Legacy(string role)
        {
            var sql = "SELECT * FROM members WHERE role = '" + role + "'";
            return Ok(_db.Members.FromSql(sql).ToList()); // expect: sf-cs-sql
        }
    }

    // Not named a controller: the parameters say themselves where they come from.
    [ApiController]
    [Route("api/reports")]
    public class Reports : ControllerBase
    {
        private readonly SqlConnection _conn;

        [HttpGet("top")]
        public IActionResult Top([FromQuery] string column, [FromHeader(Name = "X-Region")] string region)
        {
            var byColumn = _conn.Query("SELECT * FROM sales ORDER BY " + column); // expect: sf-cs-sql
            var byRegion = _conn.QueryFirstOrDefault<int>($"SELECT COUNT(*) FROM sales WHERE region = '{region}'"); // expect: sf-cs-sql
            return Ok(new { byColumn, byRegion });
        }
    }

    // Razor Pages: a bound property and a handler's parameter.
    public class FindModel : PageModel
    {
        private readonly SqlConnection _conn;

        [BindProperty(SupportsGet = true)]
        public string Term { get; set; }

        [BindProperty]
        public string Note { get; set; }

        public IEnumerable<Member> Found { get; private set; }

        public void OnGet()
        {
            Found = _conn.Query<Member>("SELECT * FROM members WHERE name LIKE '%" + Term + "%'"); // expect: sf-cs-sql
        }

        public void OnPost()
        {
            _conn.Execute("UPDATE members SET note = '" + Note + "' WHERE id = 1"); // expect: sf-cs-sql
        }

        public async Task OnPostArchiveAsync(string reason)
        {
            await _conn.ExecuteAsync("UPDATE members SET archived = 1, reason = '" + reason + "'"); // expect: sf-cs-sql
        }
    }

    public class RemoveMembers
    {
        public string Domain { get; set; }
    }

    public class Member
    {
        public int Id { get; set; }
        public string Name { get; set; }
    }
}
