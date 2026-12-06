' Careful sample for sf-vb-sql: values go in as parameters, numbers are read out first, and a
' helper's own text parameter is not request data.
Imports System.Data.SqlClient

Public Class ProductsController
    Inherits Controller

    Public Function Search(ByVal q As String) As ActionResult
        Dim cmd As New SqlCommand("SELECT * FROM Products WHERE Name LIKE @q", conn)
        cmd.Parameters.AddWithValue("@q", "%" & q & "%")
        Return View(cmd.ExecuteReader())
    End Function

    Public Function Delete() As ActionResult
        Dim id = CInt(Request.QueryString("id"))
        Dim cmd As New SqlCommand("DELETE FROM Products WHERE Id = " & id, conn)
        Return RedirectToAction("Index")
    End Function

    Private Function Count(table As String) As Integer
        Dim cmd As New SqlCommand("SELECT COUNT(*) FROM " & table, conn)
        Return CInt(cmd.ExecuteScalar())
    End Function
End Class
