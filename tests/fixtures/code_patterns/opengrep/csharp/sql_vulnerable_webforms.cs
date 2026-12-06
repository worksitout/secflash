// Sample for sf-cs-sql (classic ASP.NET: a Web Forms page's code-behind, Entity Framework 6,
// ADO.NET): must be caught on the marked lines.
using System;
using System.Data;
using System.Data.Entity;
using System.Data.SqlClient;
using System.Linq;

namespace Club.Pages
{
    public partial class Lookup : System.Web.UI.Page
    {
        private readonly SqlConnection _conn = new SqlConnection();
        private readonly ClubContext _db = new ClubContext();

        protected void Page_Load(object sender, EventArgs e)
        {
            // Request["id"] looks in the query, the form, the cookies and the server variables.
            var id = Request["id"];
            var adapter = new SqlDataAdapter("SELECT * FROM members WHERE id = " + id, _conn); // expect: sf-cs-sql
            var table = new DataTable();
            adapter.Fill(table);

            string city = Request.QueryString["city"];
            var cmd = new SqlCommand();
            cmd.Connection = _conn;
            cmd.CommandText = "SELECT * FROM members WHERE city = '" + city + "'"; // expect: sf-cs-sql

            var who = Request.Params["who"];
            _db.Database.ExecuteSqlCommand("DELETE FROM visits WHERE member = '" + who + "'"); // expect: sf-cs-sql
        }

        protected void Search_Click(object sender, EventArgs e)
        {
            var term = Request.Form["term"];
            var sql = "SELECT * FROM members WHERE name LIKE '%" + term + "%'";
            var typed = _db.Database.SqlQuery<Member>(sql).ToList(); // expect: sf-cs-sql
            var tracked = _db.Members.SqlQuery(sql).ToList(); // expect: sf-cs-sql

            // The older ObjectContext: Entity SQL and store commands, the text in a variable.
            var sort = Request.Cookies["sort"].Value;
            var entitySql = "SELECT VALUE m FROM Members AS m ORDER BY m." + sort;
            var ordered = _db.Objects.CreateQuery<Member>(entitySql); // expect: sf-cs-sql
            var stored = _db.Objects.ExecuteStoreQuery<Member>("SELECT * FROM members ORDER BY " + sort); // expect: sf-cs-sql
        }
    }

    public class Member
    {
        public int Id { get; set; }
        public string Name { get; set; }
    }
}
