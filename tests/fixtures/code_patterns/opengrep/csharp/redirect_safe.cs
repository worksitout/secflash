// Sample for sf-cs-redirect: must stay quiet. The address stays inside the app (LocalRedirect,
// a check with Url.IsLocalUrl, a route, the app's own path in front), is one of the app's own
// list, or has a fixed host.
using System.Collections.Generic;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class AccountController : Controller
    {
        private static readonly HashSet<string> Landing = new HashSet<string> { "/", "/orders", "/account" };

        // LocalRedirect refuses an address outside the app.
        [HttpPost]
        public IActionResult SignIn(string user, string returnUrl)
        {
            return LocalRedirect(returnUrl);
        }

        // Checked first.
        public IActionResult Back(string returnUrl)
        {
            if (Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }
            return RedirectToAction("Index", "Home");
        }

        public IActionResult BackEarly(string returnUrl)
        {
            if (!Url.IsLocalUrl(returnUrl))
            {
                return BadRequest();
            }
            return Redirect(returnUrl);
        }

        // Routes: the visitor picks an action or an id, never a host.
        public IActionResult Step(string step, string id)
        {
            if (step == "pay")
            {
                return RedirectToAction(step, new { id });
            }
            return Redirect(Url.Action("Show", "Orders", new { id }));
        }

        // The app's own path in front.
        public IActionResult Item(string slug)
        {
            if (slug.Length > 40)
            {
                return Redirect("/items/" + slug);
            }
            return Redirect($"/items/{slug}?from=search");
        }

        // One of the app's own pages.
        public IActionResult Land(string page)
        {
            if (!Landing.Contains(page))
            {
                page = "/";
            }
            return Redirect(page);
        }

        // A fixed host.
        public IActionResult Docs(string topic)
        {
            return Redirect("https://docs.example.com/" + topic);
        }
    }
}
