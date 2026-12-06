' Careful sample for sf-vb-redirect: only addresses on this site, checked first.
Public Class AccountController
    Inherits Controller

    Public Function LogOn(returnUrl As String) As ActionResult
        If Url.IsLocalUrl(returnUrl) Then
            Return Redirect(returnUrl)
        End If
        Return RedirectToAction("Index", "Home")
    End Function

    Public Function LogOff() As ActionResult
        Return LocalRedirect(Request.QueryString("next"))
    End Function
End Class
