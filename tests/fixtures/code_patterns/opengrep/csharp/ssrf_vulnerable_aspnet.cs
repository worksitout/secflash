// Sample for sf-cs-ssrf (ASP.NET Core; HttpClient, WebClient, WebRequest): must be caught on
// the marked lines.
using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class PreviewController : Controller
    {
        private readonly HttpClient _client;
        private readonly IHttpClientFactory _factory;

        // The whole address comes from the visitor.
        public async Task<IActionResult> Fetch(string url)
        {
            var body = await _client.GetStringAsync(url); // expect: sf-cs-ssrf
            return Ok(body.Length);
        }

        public async Task<IActionResult> Status()
        {
            var target = Request.Query["target"].ToString();
            var answer = await new HttpClient().GetAsync(target); // expect: sf-cs-ssrf
            return Ok((int)answer.StatusCode);
        }

        // The visitor picks the host.
        public async Task<IActionResult> Health(string host)
        {
            var httpClient = _factory.CreateClient();
            var answer = await httpClient.GetAsync($"http://{host}/health"); // expect: sf-cs-ssrf
            return Ok(answer.IsSuccessStatusCode);
        }

        [HttpPost]
        public async Task<IActionResult> Notify(string webhook, string message)
        {
            await _client.PostAsync(webhook, new StringContent(message)); // expect: sf-cs-ssrf
            return Accepted();
        }

        // A request message, sent later.
        public async Task<IActionResult> Head(string address)
        {
            var ask = new HttpRequestMessage(HttpMethod.Head, address); // expect: sf-cs-ssrf
            var answer = await _client.SendAsync(ask);
            return Ok(answer.Headers.ETag?.Tag);
        }

        // The older clients.
        public IActionResult Legacy(string feed)
        {
            var text = new WebClient().DownloadString(feed); // expect: sf-cs-ssrf
            return Ok(text.Length);
        }

        public IActionResult Older()
        {
            string feed = Request.Headers["X-Feed"];
            var ask = WebRequest.Create(feed); // expect: sf-cs-ssrf
            using var answer = ask.GetResponse();
            return Ok(answer.ContentLength);
        }

        // The client itself is pointed at the visitor's address.
        public async Task<IActionResult> Mirror(string origin)
        {
            var client = new HttpClient();
            client.BaseAddress = new Uri(origin); // expect: sf-cs-ssrf
            return Ok(await client.GetStringAsync("status"));
        }
    }
}
