' Careful sample for own-vb-deserialize: plain JSON into a known type, no type names.
Imports System.Text.Json
Imports Newtonsoft.Json

Public Class CartStore
    Public Function FromJson(text As String) As Cart
        Return System.Text.Json.JsonSerializer.Deserialize(Of Cart)(text)
    End Function

    Public Function Legacy(text As String) As Cart
        Dim settings As New JsonSerializerSettings With {.TypeNameHandling = TypeNameHandling.None}
        Return JsonConvert.DeserializeObject(Of Cart)(text, settings)
    End Function
End Class
