// Sample for the command rule: a shell's command line built from a value, and a program
// started with text straight from the request.
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class ToolsController : Controller
    {
        [HttpGet]
        public IActionResult Ping(string host)
        {
            Process.Start("cmd.exe", "/c ping " + host); // expect: own-cs-shell
            return Ok();
        }

        [HttpGet]
        public IActionResult Lookup(string domain)
        {
            var info = new ProcessStartInfo
            {
                FileName = "/bin/bash",
                Arguments = $"-c \"nslookup {domain}\"", // expect: own-cs-shell
                RedirectStandardOutput = true
            };
            return Ok(Process.Start(info).StandardOutput.ReadToEnd());
        }

        [HttpPost]
        public IActionResult Convert(string file)
        {
            var info = new ProcessStartInfo("convert", "-resize 50% " + file); // expect: own-cs-shell
            Process.Start(info);
            return Ok();
        }

        [HttpPost]
        public IActionResult Run(string tool)
        {
            Process.Start(tool); // expect: own-cs-shell
            return Ok();
        }
    }
}
