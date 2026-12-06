' Careful sample for sf-vb-xss: escaped before it goes into the page.
Partial Class Search
    Inherits System.Web.UI.Page

    Protected Sub Page_Load(sender As Object, e As EventArgs) Handles Me.Load
        lblResult.Text = "You searched for " & HttpUtility.HtmlEncode(Request.QueryString("q"))
        Response.Write("<p>Hello " & Server.HtmlEncode(txtName.Text) & "</p>")
    End Sub
End Class
