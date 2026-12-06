' Careful sample for sf-vb-shell: a fixed command line, and a number read out of the request.
Imports System.Diagnostics

Public Class ToolsController
    Inherits Controller

    Public Function Ping(host As String) As ActionResult
        Process.Start("cmd.exe", "/c ping -n 1 localhost")
        Return View()
    End Function

    Public Function Wait() As ActionResult
        Dim seconds = CInt(Request.QueryString("s"))
        Process.Start("timeout", "/t " & seconds)
        Return View()
    End Function
End Class
