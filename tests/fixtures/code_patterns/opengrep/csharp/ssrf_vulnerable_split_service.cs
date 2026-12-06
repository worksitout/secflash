// Sample for sf-cs-ssrf, second half of a two-file case: the address comes from
// ssrf_vulnerable_split_controller.cs, and the marked line must be caught.
using System.Net.Http;

namespace Shop.Avatars
{
    public static class AvatarFetcher
    {
        private static readonly HttpClient Client = new HttpClient();

        public static int Size(string address)
        {
            var picture = Client.GetByteArrayAsync(address).Result; // expect: sf-cs-ssrf
            return picture.Length;
        }
    }
}
