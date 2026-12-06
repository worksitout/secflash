// Sample for sf-cs-xss, first half of a two-file case: the request is read here and handed
// on. The HTML is made in xss_vulnerable_split_service.cs, where it must be caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Badges
{
    public class BadgesController : Controller
    {
        public IActionResult Show()
        {
            string label = Request.Query["label"];
            ViewBag.Badge = BadgeMaker.Make(label);
            return View();
        }
    }
}
