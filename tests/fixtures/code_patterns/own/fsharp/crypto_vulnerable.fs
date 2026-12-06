// Sample for own-fs-pwhash and own-fs-weak-cipher: must be caught on the marked lines. A
// password stored as a SHA-1 hash, and data encrypted with Triple DES in ECB mode.
module Accounts.Crypto

open System.Security.Cryptography
open System.Text

let hashPassword (password: string) =
    use sha = SHA1.Create() // expect: own-fs-pwhash
    sha.ComputeHash(Encoding.UTF8.GetBytes password) |> System.Convert.ToBase64String

let seal (data: byte[]) =
    use tdes = TripleDES.Create() // expect: own-fs-weak-cipher
    tdes.Mode <- CipherMode.ECB // expect: own-fs-weak-cipher
    tdes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length)
