// Sample for sf-cs-code (ASP.NET Core): must be caught on the marked lines. Request data is
// compiled and run as C# or as a Razor template, or names the class, the assembly or the
// method that is then made or called.
using System;
using System.Reflection;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using RazorEngine;
using RazorEngine.Templating;
using RazorLight;

namespace Shop.Controllers
{
    public class RulesController : Controller
    {
        private readonly RazorLightEngine _razor;
        private readonly PriceBook _prices;

        // A formula from the form, run as C#.
        [HttpPost]
        public async Task<IActionResult> Evaluate(string formula)
        {
            var result = await CSharpScript.EvaluateAsync(formula); // expect: sf-cs-code
            return Ok(result);
        }

        [HttpPost]
        public async Task<IActionResult> Discount()
        {
            string expression = Request.Form["expression"];
            var percent = await CSharpScript.EvaluateAsync<int>("100 - " + expression); // expect: sf-cs-code
            return Ok(percent);
        }

        // A template from the request, compiled as Razor.
        [HttpPost]
        public IActionResult Preview(string template)
        {
            var html = Engine.Razor.RunCompile(template, "preview", null, new { Shop = "Corner" }); // expect: sf-cs-code
            return Ok(html.Length);
        }

        [HttpPost]
        public async Task<IActionResult> PreviewLight(string template)
        {
            var html = await _razor.CompileRenderStringAsync("preview", template, new { Shop = "Corner" }); // expect: sf-cs-code
            return Ok(html.Length);
        }

        // The visitor names the class that is made.
        public IActionResult Handler(string handler)
        {
            var made = Activator.CreateInstance(Type.GetType(handler)); // expect: sf-cs-code
            return Ok(made.ToString());
        }

        public IActionResult Plugin(string plugin)
        {
            var assembly = Assembly.LoadFrom(plugin); // expect: sf-cs-code
            return Ok(assembly.FullName);
        }

        // The visitor names the method that is called.
        public IActionResult Call(string action)
        {
            var method = _prices.GetType().GetMethod(action); // expect: sf-cs-code
            return Ok(method.Invoke(_prices, null));
        }
    }
}
