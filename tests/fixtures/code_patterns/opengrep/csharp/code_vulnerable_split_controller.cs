// Sample for sf-cs-code, first half of a two-file case: the request is read here and handed
// on. The class is made in code_vulnerable_split_service.cs, where it must be caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Exports
{
    public class ExportsController : Controller
    {
        public IActionResult Start()
        {
            string format = Request.Query["format"];
            return Ok(Writers.For(format).ToString());
        }
    }
}
