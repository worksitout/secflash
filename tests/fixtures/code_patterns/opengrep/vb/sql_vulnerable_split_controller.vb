' Two-file sample for sf-vb-sql, first file: an action hands the query string to a store class
' in sql_vulnerable_split_service.vb, where the finding is expected.
Public Class OrdersController
    Inherits Controller

    Public Function Cancel() As ActionResult
        Dim store As New OrderStore()
        store.CancelFor(Request.QueryString("customer"))
        Return View()
    End Function
End Class
