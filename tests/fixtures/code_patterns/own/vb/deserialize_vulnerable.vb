' Sample for own-vb-deserialize: must be caught on the marked lines. Loaders that build whatever
' type the data names.
Imports System.Runtime.Serialization.Formatters.Binary
Imports Newtonsoft.Json

Public Class CartStore
    Public Function Load(data As IO.Stream) As Cart
        Dim formatter As New BinaryFormatter() ' expect: own-vb-deserialize
        Return CType(formatter.Deserialize(data), Cart)
    End Function

    Public Function FromJson(text As String) As Cart
        Dim settings As New JsonSerializerSettings With {.TypeNameHandling = TypeNameHandling.All} ' expect: own-vb-deserialize
        Return JsonConvert.DeserializeObject(Of Cart)(text, settings)
    End Function
End Class
