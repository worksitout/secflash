// Careful version: MD5 only for a file's checksum, AES in its default mode, the secure
// generator for secrets and System.Random only for things nobody has to guess.
using System;
using System.Security.Cryptography;
using System.Threading;

namespace Shop.Accounts
{
    public class CarefulSecrets
    {
        private readonly Random _random = new Random();

        public string Checksum(byte[] file)
        {
            return Convert.ToHexString(MD5.HashData(file));
        }

        public string ETag(byte[] body)
        {
            using var sha1 = SHA1.Create();
            return Convert.ToBase64String(sha1.ComputeHash(body));
        }

        public byte[] Encrypt(byte[] data, byte[] key)
        {
            using var aes = Aes.Create();
            using var triple = TripleDES.Create();
            aes.Mode = CipherMode.CBC;
            return aes.CreateEncryptor(key, aes.IV).TransformFinalBlock(data, 0, data.Length);
        }

        public string NewResetToken()
        {
            return Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        }

        public int RetryDelay(CancellationToken cancellationToken)
        {
            return _random.Next(100, 500);
        }

        public string SampleColour()
        {
            var colours = new[] { "red", "green", "blue" };
            return colours[Random.Shared.Next(colours.Length)];
        }
    }
}
