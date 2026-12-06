// Sample for sf-cs-sql, second half of a two-file case: nothing here reads a request. The
// values come from sql_vulnerable_split_controller.cs, and the marked lines must be caught.
using System.Collections.Generic;
using System.Data.SqlClient;

namespace Shop.Parcels
{
    // Called as ParcelCounts.InCity(...): a static method.
    public static class ParcelCounts
    {
        public static int InCity(string city)
        {
            using var conn = new SqlConnection(Settings.Database);
            var cmd = new SqlCommand("SELECT COUNT(*) FROM parcels WHERE city = '" + city + "'", conn); // expect: sf-cs-sql
            return (int)cmd.ExecuteScalar();
        }
    }

    // Called through a field whose type is this class.
    public class ParcelLookup
    {
        private readonly SqlConnection _conn;

        public ParcelLookup(SqlConnection conn)
        {
            _conn = conn;
        }

        public List<string> OfOwner(string owner)
        {
            var codes = new List<string>();
            var cmd = new SqlCommand($"SELECT code FROM parcels WHERE owner = '{owner}'", _conn); // expect: sf-cs-sql
            using var rows = cmd.ExecuteReader();
            while (rows.Read())
            {
                codes.Add(rows.GetString(0));
            }
            return codes;
        }
    }

    public interface IParcelArchive
    {
        int Matching(string term);
    }

    // Called through a field typed as the interface above. Not marked: Opengrep's notes say
    // it does not follow a call to the class behind an interface. If this line comes out too,
    // mark it.
    public class ParcelArchive : IParcelArchive
    {
        private readonly SqlConnection _conn;

        public int Matching(string term)
        {
            var cmd = new SqlCommand("SELECT COUNT(*) FROM archive WHERE label LIKE '%" + term + "%'", _conn); // expect: sf-cs-sql
            return (int)cmd.ExecuteScalar();
        }
    }
}
