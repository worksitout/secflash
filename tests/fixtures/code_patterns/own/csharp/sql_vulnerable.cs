// Sample for the SQL rule: text joined with a value, then run through EF Core's raw calls,
// an ADO.NET command and Dapper.
using System.Data.SqlClient;
using Dapper;
using Microsoft.EntityFrameworkCore;

namespace Shop.Data
{
    public class ProductQueries
    {
        private readonly ShopContext _db;
        private readonly SqlConnection _connection;

        public object Search(string name)
        {
            return _db.Products.FromSqlRaw("SELECT * FROM Products WHERE Name = '" + name + "'").ToList(); // expect: own-cs-sql
        }

        public object SearchInterpolated(string name)
        {
            return _db.Products.FromSqlRaw($"SELECT * FROM Products WHERE Name = '{name}'").ToList(); // expect: own-cs-sql
        }

        public int Rename(string id, string title)
        {
            var sql = string.Format("UPDATE Products SET Title = '{0}' WHERE Code = '{1}'", title, id);
            return _db.Database.ExecuteSqlRaw(sql); // expect: own-cs-sql
        }

        public object Old(string keyword)
        {
            var query = $"SELECT * FROM Products WHERE Name LIKE '%{keyword}%'";
            return _db.Products.FromSql(query).ToList(); // expect: own-cs-sql
        }

        public object Find(string email)
        {
            var command = new SqlCommand("SELECT Id FROM Users WHERE Email = '" + email + "'", _connection); // expect: own-cs-sql
            return command.ExecuteScalar();
        }

        public object FindLater(string email)
        {
            var command = _connection.CreateCommand();
            var text = @"SELECT Id FROM Users
                         WHERE Email = '" + email + "'";
            command.CommandText = text; // expect: own-cs-sql
            return command.ExecuteScalar();
        }

        public object OlderEntityFramework(ObjectContext context, string name)
        {
            return context.ExecuteStoreCommand(TransactionalBehavior.EnsureTransaction, "DELETE FROM Users WHERE Name = '" + name + "'"); // expect: own-cs-sql
        }

        public object ReadOnTheSpot(ISession session)
        {
            return session.CreateQuery("from Users where Name = '" + Request.Form["name"] + "'"); // expect: own-cs-sql
        }

        public object WithDefault(string ip)
        {
            if (string.IsNullOrEmpty(ip)) ip = "127.0.0.1";
            string query = "SELECT * FROM Users " + "WHERE LastIp = '" + ip + "'";
            return new SqliteCommand(query, _connection).ExecuteReader(); // expect: own-cs-sql
        }

        public object Orders(string customer)
        {
            return _connection.Query<Order>("SELECT * FROM Orders WHERE Customer = '" + customer + "'"); // expect: own-cs-sql
        }
    }
}
