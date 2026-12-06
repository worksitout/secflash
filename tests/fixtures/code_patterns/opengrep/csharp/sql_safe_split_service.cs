// Sample for sf-cs-sql, second half of a two-file case that must stay quiet: the page is a
// number by the time it gets here, and the payer's name is bound as a parameter.
using System.Data.SqlClient;

namespace Shop.Ledger
{
    public static class LedgerPages
    {
        public static object Rows(int page)
        {
            using var conn = new SqlConnection(Settings.Database);
            var cmd = new SqlCommand("SELECT * FROM ledger ORDER BY id OFFSET " + (page * 50) + " ROWS", conn);
            return cmd.ExecuteScalar();
        }
    }

    public class LedgerReader
    {
        private readonly SqlConnection _conn;

        public LedgerReader(SqlConnection conn)
        {
            _conn = conn;
        }

        public decimal TotalFor(string payer)
        {
            var cmd = new SqlCommand("SELECT SUM(amount) FROM ledger WHERE payer = @payer", _conn);
            cmd.Parameters.AddWithValue("@payer", payer);
            return (decimal)cmd.ExecuteScalar();
        }
    }
}
