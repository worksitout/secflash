// Sample for sf-cs-shell: must stay quiet, because the value is checked against the app's own
// list before it is used. It is not called a safe sample: our own line rule (own-cs-shell)
// reads one statement and reports a program named by a parameter; the rule that follows data
// sees the check above it.
using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class InspectController : Controller
    {
        private static readonly HashSet<string> Tools = new HashSet<string> { "convert", "identify" };

        public IActionResult Inspect(string tool)
        {
            if (!Tools.Contains(tool))
            {
                return BadRequest();
            }
            Process.Start(tool, "cover.png");
            return Ok();
        }
    }
}
