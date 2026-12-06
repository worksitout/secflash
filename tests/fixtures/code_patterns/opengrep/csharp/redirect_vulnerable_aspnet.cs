// Sample for sf-cs-redirect (ASP.NET Core MVC): must be caught on the marked lines.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class SessionController : Controller
    {
        // After sign-in the visitor is sent wherever the link said.
        [HttpPost]
        public IActionResult SignIn(string user, string returnUrl)
        {
            return Redirect(returnUrl); // expect: sf-cs-redirect
        }

        public IActionResult Leave()
        {
            var next = Request.Query["next"];
            Response.Redirect(next); // expect: sf-cs-redirect
            return new EmptyResult();
        }

        public IActionResult Moved(string to)
        {
            return RedirectPermanent(to); // expect: sf-cs-redirect
        }

        public IActionResult Out(string url)
        {
            return new RedirectResult(url); // expect: sf-cs-redirect
        }

        // The visitor picks the host.
        public IActionResult Partner(string host)
        {
            return Redirect("https://" + host + "/welcome"); // expect: sf-cs-redirect
        }

        // A default for a missing value is no check of where a given one leads.
        public IActionResult Back(string returnUrl)
        {
            if (string.IsNullOrEmpty(returnUrl))
            {
                returnUrl = "/";
            }
            return Redirect(returnUrl); // expect: sf-cs-redirect
        }

        public IActionResult ByHeader()
        {
            Response.Headers["Location"] = Request.Query["go"]; // expect: sf-cs-redirect
            return StatusCode(302);
        }
    }
}
