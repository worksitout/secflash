// Sample for sf-cs-redirect (classic ASP.NET code-behind, and a minimal API): must be caught
// on the marked lines.
using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Club.Pages
{
    public partial class Login : System.Web.UI.Page
    {
        protected void SignIn_Click(object sender, EventArgs e)
        {
            var back = Request.QueryString["ReturnUrl"];
            Response.Redirect(back); // expect: sf-cs-redirect
        }

        protected void Skip_Click(object sender, EventArgs e)
        {
            Response.Redirect(Request["url"], false); // expect: sf-cs-redirect
        }
    }

    public static class Routes
    {
        public static void Map(WebApplication app)
        {
            app.MapGet("/go", (string to) => Results.Redirect(to)); // expect: sf-cs-redirect
        }
    }
}
