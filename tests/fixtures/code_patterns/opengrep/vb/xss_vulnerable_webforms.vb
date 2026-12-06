' Sample for sf-vb-xss (Web Forms code-behind and a handler): must be caught on the marked lines.
' Request data written into the page without escaping.
Partial Class Search
    Inherits System.Web.UI.Page

    Protected Sub Page_Load(sender As Object, e As EventArgs) Handles Me.Load
        lblResult.Text = "You searched for " & Request.QueryString("q") ' expect: sf-vb-xss
        Response.Write("<p>Hello " & txtName.Text & "</p>") ' expect: sf-vb-xss
    End Sub
End Class
