// Careful sample for own-fs-pwhash and own-fs-weak-cipher: PBKDF2 for passwords, AES for data,
// and SHA-1 only as a file checksum.
module Accounts.Crypto

open System.Security.Cryptography

let hashPassword (password: string) (salt: byte[]) =
    Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32)

let seal (data: byte[]) =
    use aes = Aes.Create()
    aes.EncryptCbc(data, aes.IV)

let checksum (file: System.IO.Stream) =
    use sha = SHA1.Create()
    sha.ComputeHash file
