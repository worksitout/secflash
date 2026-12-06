' Careful sample for own-vb-tls-off: the callback checks the certificate, and a comment about
' "Function(m, c, ch, e) True" is not code.
Imports System.Net.Http
Imports System.Net.Security

Public Module Http
    Public Function MakeClient() As HttpClient
        Dim handler As New HttpClientHandler()
        ' ServerCertificateCustomValidationCallback = Function(m, c, ch, e) True
        handler.ServerCertificateCustomValidationCallback = Function(m, c, ch, e) e = SslPolicyErrors.None
        Return New HttpClient(handler)
    End Function
End Module
