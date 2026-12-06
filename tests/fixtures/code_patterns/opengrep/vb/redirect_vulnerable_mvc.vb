' Sample for sf-vb-redirect (ASP.NET MVC and Web Forms in VB.NET): must be caught on the marked
' lines. The address to send the visitor to comes from the request.
Public Class AccountController
    Inherits Controller

    Public Function LogOn(returnUrl As String) As ActionResult
        Return Redirect(returnUrl) ' expect: sf-vb-redirect
    End Function

    Public Function LogOff() As ActionResult
        Response.Redirect(Request.QueryString("next")) ' expect: sf-vb-redirect
        Return Nothing
    End Function
End Class
