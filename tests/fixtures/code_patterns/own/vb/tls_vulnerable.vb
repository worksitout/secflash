' Sample for own-vb-tls-off: must be caught on the marked lines. Certificate checks replaced by
' ones that accept any certificate.
Imports System.Net
Imports System.Net.Http
Imports System.Net.Security

Public Module Http
    Public Function MakeClient() As HttpClient
        Dim handler As New HttpClientHandler()
        handler.ServerCertificateCustomValidationCallback = Function(m, c, ch, e) True ' expect: own-vb-tls-off
        Return New HttpClient(handler)
    End Function

    Public Sub Legacy()
        ServicePointManager.ServerCertificateValidationCallback = New RemoteCertificateValidationCallback(AddressOf AcceptAll) ' expect: own-vb-tls-off
        Dim other As New HttpClientHandler With {
            .ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator ' expect: own-vb-tls-off
        }
    End Sub

    Private Function AcceptAll(sender As Object, cert As Object, chain As Object, errors As SslPolicyErrors) As Boolean
        Return True
    End Function
End Module
