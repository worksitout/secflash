// Sample for sf-cs-xss (classic ASP.NET, a Web Forms page's code-behind): must be caught on
// the marked lines. A label and a literal print their Text as it is.
using System;
using System.Web.UI.HtmlControls;
using System.Web.UI.WebControls;

namespace Club.Pages
{
    public partial class Welcome : System.Web.UI.Page
    {
        protected Label lblGreeting;
        protected Literal litResult;
        protected HtmlGenericControl resultPanel;

        protected void Page_Load(object sender, EventArgs e)
        {
            lblGreeting.Text = "Hello " + Request["name"]; // expect: sf-cs-xss

            string term = Request.QueryString["q"];
            litResult.Text = term; // expect: sf-cs-xss
        }

        protected void Comment_Click(object sender, EventArgs e)
        {
            var comment = Request.Form["comment"];
            Response.Write("<p>" + comment + "</p>"); // expect: sf-cs-xss
            resultPanel.InnerHtml = "<em>" + comment + "</em>"; // expect: sf-cs-xss
        }

        // Not an event handler, but still inside the page's class.
        private void ShowError()
        {
            lblGreeting.Text = Request.Params["error"]; // expect: sf-cs-xss
        }
    }
}
