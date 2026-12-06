' Careful sample for sf-vb-path: only the file's own name is kept.
Imports System.IO

Public Class FilesController
    Inherits Controller

    Public Function Download(name As String) As ActionResult
        Dim full = Path.Combine("C:\uploads", Path.GetFileName(name))
        Return File(full, "application/octet-stream")
    End Function

    Public Function Show() As ActionResult
        Dim text = File.ReadAllText(Server.MapPath("~/docs/readme.txt"))
        Return Content(text)
    End Function
End Class
