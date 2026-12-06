// Sample for sf-cs-shell (ASP.NET Core): must be caught on the marked lines.
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class NetToolsController : Controller
    {
        // A shell's command line with the value joined in.
        public IActionResult Ping(string host)
        {
            Process.Start("cmd.exe", "/c ping " + host); // expect: sf-cs-shell
            return Ok();
        }

        // The command line set on a start info after it is made.
        public IActionResult Lookup()
        {
            var domain = Request.Query["domain"];
            var info = new ProcessStartInfo();
            info.FileName = "/bin/sh";
            info.Arguments = $"-c \"nslookup {domain}\""; // expect: sf-cs-shell
            return Ok(Process.Start(info).Id);
        }

        // A start info filled in as it is made.
        public IActionResult Resize(string file)
        {
            var info = new ProcessStartInfo
            {
                FileName = "convert",
                Arguments = "-resize 50% " + file, // expect: sf-cs-shell
                RedirectStandardOutput = true
            };
            using var process = Process.Start(info);
            return Ok(process.StandardOutput.ReadToEnd());
        }

        // Program and command line handed to the start info together.
        public IActionResult Thumb(string file)
        {
            var info = new ProcessStartInfo("convert", "-thumbnail 80 " + file); // expect: sf-cs-shell
            Process.Start(info);
            return Ok();
        }

        // The visitor names the program itself.
        public IActionResult Run()
        {
            string tool = Request.Form["tool"];
            Process.Start(tool); // expect: sf-cs-shell
            return Ok();
        }

        // process.StartInfo, set after the process object is made.
        public IActionResult Archive(string folder)
        {
            var process = new Process();
            process.StartInfo.FileName = "tar";
            process.StartInfo.Arguments = "-czf backup.tgz " + folder; // expect: sf-cs-shell
            process.Start();
            return Ok();
        }
    }
}
