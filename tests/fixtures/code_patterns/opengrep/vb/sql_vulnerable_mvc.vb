' Sample for sf-vb-sql (ASP.NET MVC and Web API in VB.NET): must be caught on the marked lines.
' An action's text parameter and the query string pasted into SQL text.
Imports System.Data.SqlClient
Imports Dapper

Public Class ProductsController
    Inherits Controller

    Public Function Search(ByVal q As String) As ActionResult
        Dim sql As String = "SELECT * FROM Products WHERE Name LIKE '%" & q & "%'"
        Dim cmd As New SqlCommand(sql, conn) ' expect: sf-vb-sql
        Return View(cmd.ExecuteReader())
    End Function

    Function Details(name As String) As JsonResult
        Dim rows = db.Database.SqlQuery(Of Product)("SELECT * FROM Products WHERE Name = '" + name + "'") ' expect: sf-vb-sql
        Return Json(rows)
    End Function

    Public Function Delete() As ActionResult
        Dim id = Request.QueryString("id")
        Dim cmd As New SqlCommand()
        cmd.CommandText = "DELETE FROM Products WHERE Id = " & id ' expect: sf-vb-sql
        Return RedirectToAction("Index")
    End Function

    Public Function Owner() As ActionResult
        Dim rows = connection.Query(Of Product)("SELECT * FROM Products WHERE Owner = '" & Request.Form("owner") & "'") ' expect: sf-vb-sql
        Return View(rows)
    End Function
End Class
