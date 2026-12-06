// Sample for sf-cs-shell, first half of a two-file case: the request is read here and handed
// on. The command is started in shell_vulnerable_split_service.cs, where it must be caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Uptime
{
    public class UptimeController : Controller
    {
        public IActionResult Check()
        {
            string host = Request.Query["host"];
            return Ok(Probe.Reach(host));
        }
    }
}
