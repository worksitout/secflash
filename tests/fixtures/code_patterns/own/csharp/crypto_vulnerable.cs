// Sample for the hashing, cipher and random rules.
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Shop.Accounts
{
    public class Secrets
    {
        private static readonly Random _random = new Random();

        public string HashPassword(string password)
        {
            using (var md5 = MD5.Create()) // expect: own-cs-pwhash
            {
                return Convert.ToBase64String(md5.ComputeHash(Encoding.UTF8.GetBytes(password)));
            }
        }

        public byte[] Legacy(string pwd)
        {
            return SHA1.HashData(Encoding.UTF8.GetBytes(pwd)); // expect: own-cs-pwhash
        }

        public string Sign(string message)
        {
            using var sha1 = new SHA1Managed(); // expect: own-cs-weak-hash
            return Convert.ToHexString(sha1.ComputeHash(Encoding.UTF8.GetBytes(message)));
        }

        public byte[] Encrypt(byte[] data, byte[] key)
        {
            using var des = DES.Create(); // expect: own-cs-weak-cipher
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB; // expect: own-cs-weak-cipher
            return aes.CreateEncryptor(key, null).TransformFinalBlock(data, 0, data.Length);
        }

        public string NewResetToken()
        {
            const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            return new string(Enumerable.Repeat(chars, 32).Select(s => s[_random.Next(s.Length)]).ToArray()); // expect: own-cs-random
        }

        public string NewCode()
        {
            var otp = Random.Shared.Next(100000, 999999).ToString(); // expect: own-cs-random
            return otp;
        }
    }
}
