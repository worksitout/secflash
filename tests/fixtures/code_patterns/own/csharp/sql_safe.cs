// Careful version: the calls that turn {holes} into parameters, placeholders with values
// handed over beside the text, numbers, constants and names picked from the code's own list.
using System.Data.SqlClient;
using Dapper;
using Microsoft.EntityFrameworkCore;

namespace Shop.Data
{
    public class CarefulQueries
    {
        private const string Table = "Products";
        private readonly ShopContext _db;
        private readonly SqlConnection _connection;

        public object Search(string name)
        {
            return _db.Products.FromSqlInterpolated($"SELECT * FROM Products WHERE Name = {name}").ToList();
        }

        public object SearchNewer(string name)
        {
            return _db.Products.FromSql($"SELECT * FROM Products WHERE Name = {name}").ToList();
        }

        public int Rename(string id, string title)
        {
            _db.Database.ExecuteSqlInterpolated($"UPDATE Products SET Title = {title} WHERE Code = {id}");
            _db.Database.ExecuteSql($"UPDATE Products SET Title = {title} WHERE Code = {id}");
            return _db.Database.ExecuteSqlRaw("UPDATE Products SET Title = {0} WHERE Code = {1}", title, id);
        }

        public object Find(string email)
        {
            var command = new SqlCommand("SELECT Id FROM Users WHERE Email = @email", _connection);
            command.Parameters.AddWithValue("@email", email);
            return command.ExecuteScalar();
        }

        public object Orders(string customer, int page)
        {
            var rows = _connection.Query<Order>(
                "SELECT * FROM Orders WHERE Customer = @customer", new { customer });
            var paged = _connection.Query<Order>($"SELECT * FROM Orders WHERE Page = {page}");
            return new { rows, paged };
        }

        public object Parsed(string page, string size, string shop)
        {
            var number = int.Parse(page);
            var rows = System.Convert.ToInt32(size);
            var key = System.Guid.Parse(shop);
            var command = new SqlCommand(
                $"SELECT * FROM Orders WHERE Shop = '{key}' ORDER BY Id OFFSET {number * rows} ROWS",
                _connection);
            return command.ExecuteScalar();
        }

        public object Count()
        {
            var status = "open";
            return _db.Products.FromSqlRaw($"SELECT * FROM {Table} WHERE Status = '{status}'").ToList();
        }

        public object Sorted(string column)
        {
            // "SELECT * FROM Products WHERE Name = '" + name + "'" is what not to write.
            return _db.Products.FromSqlRaw("SELECT * FROM Products ORDER BY " + Columns.Pick(column)).ToList();
        }
    }
}
