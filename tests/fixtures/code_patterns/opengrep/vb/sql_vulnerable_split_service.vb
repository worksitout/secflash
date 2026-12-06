' Two-file sample for sf-vb-sql, second file: the customer name from the controller in
' sql_vulnerable_split_controller.vb is pasted into SQL text here.
Imports System.Data.SqlClient

Public Class OrderStore
    Public Sub CancelFor(customer As String)
        Dim cmd As New SqlCommand("UPDATE Orders SET State = 'x' WHERE Customer = '" & customer & "'", conn) ' expect: sf-vb-sql
        cmd.ExecuteNonQuery()
    End Sub
End Class
