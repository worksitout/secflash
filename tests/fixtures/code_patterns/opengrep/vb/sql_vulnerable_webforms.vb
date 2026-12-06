' Sample for sf-vb-sql (Web Forms code-behind): must be caught on the marked lines. What the
' visitor typed into the text boxes pasted into SQL text.
Imports System.Data.OleDb

Partial Class Login
    Inherits System.Web.UI.Page

    Protected Sub btnLogin_Click(sender As Object, e As EventArgs) Handles btnLogin.Click
        Dim sql = "SELECT * FROM Users WHERE Name = '" & txtUser.Text & "' AND Pass = '" & txtPass.Text & "'"
        Dim adapter As New OleDbDataAdapter(sql, conn) ' expect: sf-vb-sql
        adapter.Fill(table)
    End Sub
End Class
