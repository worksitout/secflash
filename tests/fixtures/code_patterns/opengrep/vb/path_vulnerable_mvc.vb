' Sample for sf-vb-path (ASP.NET MVC and classic ASP.NET in VB.NET): must be caught on the marked
' lines. A file name from the request reads, sends or deletes any file the app can reach.
Imports System.IO

Public Class FilesController
    Inherits Controller

    Public Function Download(name As String) As ActionResult
        Dim full = Path.Combine("C:\uploads", name)
        Return File(full, "application/octet-stream") ' expect: sf-vb-path
    End Function

    Public Function Show() As ActionResult
        Dim text = File.ReadAllText(Server.MapPath("~/docs/") & Request.QueryString("doc")) ' expect: sf-vb-path
        Response.TransmitFile(Request("report")) ' expect: sf-vb-path
        Return Content(text)
    End Function
End Class
