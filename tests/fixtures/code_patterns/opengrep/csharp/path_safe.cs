// Sample for sf-cs-path: must stay quiet. Only the file's own name is used, the full path is
// checked to stay in its folder, the name comes from a number or the app's own list, or what
// is handed over is a stream or bytes and not a path.
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class InvoicesController : Controller
    {
        private static readonly HashSet<string> Templates = new HashSet<string> { "plain.html", "summer.html" };
        private readonly string _root = "/var/shop/invoices";
        private readonly ShopContext _db;

        // Path.GetFileName drops every folder from what was sent.
        public IActionResult Show(string name)
        {
            var path = Path.Combine(_root, Path.GetFileName(name));
            return PhysicalFile(path, "application/pdf");
        }

        // The full path is checked to start with the folder.
        public IActionResult Checked(string name)
        {
            var full = Path.GetFullPath(Path.Combine(_root, name));
            if (!full.StartsWith(_root + Path.DirectorySeparatorChar))
            {
                return Forbid();
            }
            return PhysicalFile(full, "application/pdf");
        }

        // A number picks the file.
        public IActionResult ByNumber(int number)
        {
            var text = System.IO.File.ReadAllText(Path.Combine(_root, number + ".txt"));
            return Ok(text);
        }

        // One of the app's own names.
        public IActionResult Template(string template)
        {
            if (!Templates.Contains(template))
            {
                return NotFound();
            }
            return Ok(System.IO.File.ReadAllText(Path.Combine(_root, "templates", template)));
        }

        // The upload gets a name the app makes; only its ending is kept.
        [HttpPost]
        public async Task<IActionResult> Upload(IFormFile upload)
        {
            var name = Guid.NewGuid() + Path.GetExtension(upload.FileName);
            using var saved = new FileStream(Path.Combine(_root, name), FileMode.Create);
            await upload.CopyToAsync(saved);
            using var reader = new StreamReader(upload.OpenReadStream());
            return Ok(await reader.ReadToEndAsync());
        }

        // The request body is a stream, and stored bytes are not a path.
        [HttpPost]
        public async Task<IActionResult> Echo(int id)
        {
            using var reader = new StreamReader(Request.Body);
            var note = await reader.ReadToEndAsync();
            await System.IO.File.WriteAllTextAsync(Path.Combine(_root, id + ".note"), note);
            var bytes = _db.Invoices.Find(id).Pdf;
            return File(bytes, "application/pdf");
        }
    }
}
