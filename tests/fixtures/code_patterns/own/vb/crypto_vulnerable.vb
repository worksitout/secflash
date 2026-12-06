' Sample for own-vb-pwhash and own-vb-weak-cipher: must be caught on the marked lines. A
' password stored as an MD5 hash, and data encrypted with DES in ECB mode.
Imports System.Security.Cryptography
Imports System.Text

Public Class Accounts
    Public Function HashPassword(password As String) As String
        Using md5Hash = MD5.Create() ' expect: own-vb-pwhash
            Return Convert.ToBase64String(md5Hash.ComputeHash(Encoding.UTF8.GetBytes(password)))
        End Using
    End Function

    Public Function Seal(data As Byte()) As Byte()
        Dim des = DES.Create() ' expect: own-vb-weak-cipher
        des.Mode = CipherMode.ECB ' expect: own-vb-weak-cipher
        Return des.CreateEncryptor().TransformFinalBlock(data, 0, data.Length)
    End Function
End Class
