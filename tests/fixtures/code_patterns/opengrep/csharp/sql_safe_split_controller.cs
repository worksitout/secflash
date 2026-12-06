// Sample for sf-cs-sql, first half of a two-file case that must stay quiet: the request is
// read here, turned into a number or handed on as it is, and sql_safe_split_service.cs builds
// its SQL from the number and binds the text.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Ledger
{
    public class LedgerController : Controller
    {
        private readonly LedgerReader _reader;

        public LedgerController(LedgerReader reader)
        {
            _reader = reader;
        }

        public IActionResult Page()
        {
            var page = int.Parse(Request.Query["page"]);
            return Ok(LedgerPages.Rows(page));
        }

        public IActionResult ForPayer()
        {
            string payer = Request.Query["payer"];
            return Ok(_reader.TotalFor(payer));
        }
    }
}
