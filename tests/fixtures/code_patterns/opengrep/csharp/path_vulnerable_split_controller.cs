// Sample for sf-cs-path, first half of a two-file case: the request is read here and handed
// on. The file is opened in path_vulnerable_split_service.cs, where it must be caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Manuals
{
    public class ManualsController : Controller
    {
        public IActionResult Page()
        {
            string name = Request.Query["name"];
            return Ok(ManualShelf.Take(name));
        }
    }
}
