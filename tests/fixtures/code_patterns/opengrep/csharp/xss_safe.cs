// Sample for sf-cs-xss: must stay quiet. The value is encoded, sent as plain text or JSON,
// handed to a view (Razor encodes it), or put in a control that encodes its own text.
using System;
using System.Net;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using System.Web;
using System.Web.UI.WebControls;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class ProfileController : Controller
    {
        // Encoded before it goes into the page.
        public IActionResult Hello(string name)
        {
            return Content("<h1>Hello " + HtmlEncoder.Default.Encode(name) + "</h1>", "text/html");
        }

        public async Task Search()
        {
            var term = WebUtility.HtmlEncode(Request.Query["q"]);
            await Response.WriteAsync($"<p>No results for {term}</p>");
        }

        public IActionResult Banner(string label)
        {
            ViewBag.Banner = new HtmlString("<b>" + HttpUtility.HtmlEncode(label) + "</b>");
            return View();
        }

        // Plain text and JSON are not read as HTML.
        public IActionResult Plain(string name)
        {
            if (name.Length > 20)
            {
                return Content(name, "text/plain");
            }
            return Json(new { name });
        }

        // A view prints it encoded.
        public IActionResult Show(string name, int age)
        {
            ViewBag.Name = name;
            ViewData["Title"] = "Profile of " + name;
            return View(new HtmlString("<i>" + age + "</i>"));
        }
    }

    public partial class Edit : System.Web.UI.Page
    {
        protected Label lblName;
        protected TextBox txtName;

        protected void Page_Load(object sender, EventArgs e)
        {
            lblName.Text = Server.HtmlEncode(Request["name"]);
            txtName.Text = Request["name"];
            Response.Write(HttpUtility.HtmlEncode(Request.QueryString["note"]));
            lblName.ToolTip = "Saved";
        }
    }
}
