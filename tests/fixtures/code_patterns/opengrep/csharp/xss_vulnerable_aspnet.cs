// Sample for sf-cs-xss (ASP.NET Core: controllers, a tag helper, an HTML helper, a minimal
// API): must be caught on the marked lines. Razor encodes what a view prints; these lines
// write HTML themselves or mark a value as ready-made HTML.
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.AspNetCore.Razor.TagHelpers;

namespace Shop.Controllers
{
    public class GreetingController : Controller
    {
        // An HTML page built by hand.
        public IActionResult Hello(string name)
        {
            return Content("<h1>Hello " + name + "</h1>", "text/html"); // expect: sf-cs-xss
        }

        // Written straight into the response.
        public async Task Search()
        {
            var term = Request.Query["q"];
            Response.ContentType = "text/html";
            await Response.WriteAsync($"<p>No results for {term}</p>"); // expect: sf-cs-xss
        }

        // Marked as ready-made HTML for the view to print as it is.
        public IActionResult Banner(string label)
        {
            ViewBag.Banner = new HtmlString("<b>" + label + "</b>"); // expect: sf-cs-xss
            return View();
        }

        // Blazor's way of saying the same.
        public IActionResult Note(string note)
        {
            var markup = (MarkupString)note; // expect: sf-cs-xss
            return View(markup);
        }
    }

    public class HighlightTagHelper : TagHelper
    {
        public IHttpContextAccessor Accessor { get; set; }

        public override void Process(TagHelperContext context, TagHelperOutput output)
        {
            var term = Accessor.HttpContext.Request.Query["q"];
            output.Content.SetHtmlContent("<mark>" + term + "</mark>"); // expect: sf-cs-xss
        }
    }

    public static class GreetingHelpers
    {
        public static IHtmlContent Welcome(this IHtmlHelper Html)
        {
            var name = Html.ViewContext.HttpContext.Request.Cookies["name"];
            return Html.Raw("<span>Welcome back, " + name + "</span>"); // expect: sf-cs-xss
        }
    }

    public static class Pages
    {
        public static void Map(WebApplication app)
        {
            app.MapGet("/hi", (string name) => Results.Content($"<p>Hi {name}</p>", "text/html")); // expect: sf-cs-xss
        }
    }
}
