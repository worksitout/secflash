// Sample for sf-cs-path (classic ASP.NET, a Web Forms page's code-behind): must be caught on
// the marked lines.
using System;
using System.IO;

namespace Club.Pages
{
    public partial class Papers : System.Web.UI.Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            var doc = Request["doc"];
            Response.WriteFile(Server.MapPath("~/papers/" + doc)); // expect: sf-cs-path

            string report = Request.QueryString["report"];
            var path = Path.Combine(Server.MapPath("~/reports"), report);
            Response.TransmitFile(path); // expect: sf-cs-path
        }

        protected void Save_Click(object sender, EventArgs e)
        {
            var sent = Request.Files[0];
            sent.SaveAs(Server.MapPath("~/inbox/") + sent.FileName); // expect: sf-cs-path

            using (var reader = new StreamReader(Server.MapPath("~/notes/" + Request.Form["note"]))) // expect: sf-cs-path
            {
                var first = reader.ReadLine();
            }
        }
    }
}
