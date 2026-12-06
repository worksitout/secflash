' Sample for sf-vb-shell (ASP.NET MVC in VB.NET): must be caught on the marked lines. A host
' name from the request becomes part of a command line.
Imports System.Diagnostics

Public Class ToolsController
    Inherits Controller

    Public Function Ping(host As String) As ActionResult
        Process.Start("cmd.exe", "/c ping -n 1 " & host) ' expect: sf-vb-shell
        Return View()
    End Function

    Public Function Lookup() As ActionResult
        Dim info As New ProcessStartInfo("nslookup")
        info.Arguments = Request.QueryString("name") ' expect: sf-vb-shell
        Process.Start(info)
        Shell("tracert " & Request("target"), AppWinStyle.Hide) ' expect: sf-vb-shell
        Return View()
    End Function
End Class
