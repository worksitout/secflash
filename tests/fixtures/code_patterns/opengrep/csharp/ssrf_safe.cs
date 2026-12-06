// Sample for sf-cs-ssrf: must stay quiet. The host is fixed or the app's own setting and the
// visitor fills in a path at most, the address is checked against the app's own list of
// hosts, or the request data travels in the body.
using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class RatesController : Controller
    {
        private static readonly HashSet<string> Partners = new HashSet<string> { "rates.example.com", "fx.example.net" };
        private readonly HttpClient _client;
        private readonly string _baseUrl;
        private readonly RatesOptions _options;

        // A fixed host in front.
        public async Task<IActionResult> ByCurrency(string currency)
        {
            var a = await _client.GetStringAsync("https://rates.example.com/latest/" + currency);
            var b = await _client.GetStringAsync($"https://rates.example.com/latest/{currency}");
            return Ok(new { a, b });
        }

        // A path under the client's own base address.
        public async Task<IActionResult> ByDay(string day)
        {
            var a = await _client.GetStringAsync("history/" + day);
            var b = await _client.GetStringAsync($"/history/{day}");
            return Ok(new { a, b });
        }

        // The app's own setting in front.
        public async Task<IActionResult> ByPair(string pair)
        {
            var a = await _client.GetStringAsync(_baseUrl + "/pairs/" + pair);
            var b = await _client.GetStringAsync($"{_options.BaseUrl}/pairs/{pair}");
            return Ok(new { a, b });
        }

        // A number in the address.
        public async Task<IActionResult> ById(int id)
        {
            return Ok(await _client.GetStringAsync("https://rates.example.com/rate/" + id));
        }

        // The address is taken apart and its host must be one of ours.
        public async Task<IActionResult> FromPartner(string url)
        {
            var uri = new Uri(url);
            if (!Partners.Contains(uri.Host))
            {
                return BadRequest();
            }
            return Ok(await _client.GetStringAsync(uri));
        }

        // The request data is what is sent, not where it goes.
        [HttpPost]
        public async Task<IActionResult> Report(string note)
        {
            await _client.PostAsync("https://rates.example.com/notes", new StringContent(note));
            var ask = new HttpRequestMessage(HttpMethod.Post, "https://rates.example.com/notes")
            {
                Content = new StringContent(note)
            };
            await _client.SendAsync(ask);
            return Accepted();
        }
    }

    public class RatesOptions
    {
        public string BaseUrl { get; set; }
    }
}
