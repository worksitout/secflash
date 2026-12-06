// Sample for sf-cs-path (ASP.NET Core): must be caught on the marked lines.
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class DocumentsController : Controller
    {
        private readonly string _root = "/var/shop/documents";

        // The name joined onto a folder: ../ walks out of it.
        public IActionResult Show(string name)
        {
            var text = System.IO.File.ReadAllText(Path.Combine(_root, name)); // expect: sf-cs-path
            return Ok(text);
        }

        public IActionResult Download(string name)
        {
            return PhysicalFile("/var/shop/documents/" + name, "application/pdf"); // expect: sf-cs-path
        }

        public IActionResult Open()
        {
            var path = Path.Combine(_root, Request.Query["file"]);
            var stream = new FileStream(path, FileMode.Open); // expect: sf-cs-path
            return Ok(stream.Length);
        }

        public async Task<IActionResult> Raw(string name)
        {
            var path = $"{_root}/{name}";
            var bytes = await System.IO.File.ReadAllBytesAsync(path); // expect: sf-cs-path
            return Ok(bytes.Length);
        }

        // An upload saved under the name the browser sent.
        [HttpPost]
        public async Task<IActionResult> Upload(IFormFile upload)
        {
            var target = Path.Combine(_root, upload.FileName);
            using var saved = new FileStream(target, FileMode.Create); // expect: sf-cs-path
            await upload.CopyToAsync(saved);
            return Ok();
        }

        [HttpPost]
        public IActionResult Remove()
        {
            System.IO.File.Delete(_root + "/" + Request.Form["file"]); // expect: sf-cs-path
            return NoContent();
        }

        public IActionResult List(string folder)
        {
            var names = Directory.GetFiles(Path.Combine(_root, folder)); // expect: sf-cs-path
            return Ok(names);
        }

        // Where a copy is written.
        [HttpPost]
        public IActionResult Duplicate(string target)
        {
            System.IO.File.Copy(Path.Combine(_root, "template.docx"), Path.Combine(_root, target)); // expect: sf-cs-path
            return Ok();
        }
    }
}
