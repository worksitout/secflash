// Sample for sf-cs-shell: must stay quiet. Fixed programs with fixed text, arguments handed
// over one by one (no shell and no program splits them), and numbers.
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class MediaController : Controller
    {
        // The value is one argument in a list.
        public IActionResult Resize(string file)
        {
            var info = new ProcessStartInfo("convert");
            info.ArgumentList.Add("-resize");
            info.ArgumentList.Add("50%");
            info.ArgumentList.Add(file);
            Process.Start(info);
            return Ok();
        }

        // A number can't carry a command.
        public IActionResult Rotate(int degrees)
        {
            Process.Start("convert", "-rotate " + degrees + " cover.png cover.png");
            return Ok();
        }

        public IActionResult Scale()
        {
            var width = int.Parse(Request.Query["width"]);
            var info = new ProcessStartInfo { FileName = "convert", Arguments = "-scale " + width + " cover.png" };
            Process.Start(info);
            return Ok();
        }

        // Nothing from the request at all.
        public IActionResult Warm()
        {
            Process.Start("cmd.exe", "/c echo ready");
            var process = new Process();
            process.StartInfo.FileName = "identify";
            process.StartInfo.Arguments = "-version";
            process.Start();
            return Ok();
        }
    }
}
