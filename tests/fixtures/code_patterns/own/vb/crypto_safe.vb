' Careful sample for own-vb-pwhash and own-vb-weak-cipher: a password stretched with PBKDF2, AES
' in its default mode, and MD5 only as a file checksum.
Imports System.Security.Cryptography

Public Class Accounts
    Public Function HashPassword(password As String, salt As Byte()) As Byte()
        Return Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32)
    End Function

    Public Function Seal(data As Byte()) As Byte()
        Using aes = System.Security.Cryptography.Aes.Create()
            Return aes.EncryptCbc(data, aes.IV)
        End Using
    End Function

    Public Function Checksum(file As IO.Stream) As Byte()
        Using md5Hash = MD5.Create()
            Return md5Hash.ComputeHash(file)
        End Using
    End Function
End Class
