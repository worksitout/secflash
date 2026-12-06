// Sample for sf-cs-deserialize, first half of a two-file case: the request is read here and
// handed on. The loader is made in deserialize_vulnerable_split_service.cs, where it must be
// caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Exchange
{
    public class ExchangeController : Controller
    {
        [HttpPost]
        public IActionResult Take()
        {
            string kind = Request.Query["kind"];
            return Ok(Inbox.Read(kind, Request.Body));
        }
    }
}
