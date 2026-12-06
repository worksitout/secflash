// Sample for sf-cs-code: must stay quiet. The script and the template are the app's own and
// the request only fills in their data; the class and the method are named in the code or
// picked from the app's own table.
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using RazorEngine;
using RazorEngine.Templating;
using RazorLight;

namespace Shop.Controllers
{
    public class OffersController : Controller
    {
        private const string Template = "<p>Hello @Model.Name</p>";
        private static readonly Dictionary<string, Type> Handlers = new Dictionary<string, Type>
        {
            ["email"] = typeof(EmailOffer),
            ["sms"] = typeof(SmsOffer),
        };
        private readonly RazorLightEngine _razor;
        private readonly PriceBook _prices;

        // The app's own script; the visitor's number goes in as a value.
        [HttpPost]
        public async Task<IActionResult> Evaluate(int quantity)
        {
            var total = await CSharpScript.EvaluateAsync<int>("Quantity * 3", globals: new Order { Quantity = quantity });
            return Ok(total);
        }

        // The app's own template; the request data is its model.
        [HttpPost]
        public async Task<IActionResult> Preview(string name)
        {
            var a = Engine.Razor.RunCompile(Template, "offer", null, new { Name = name });
            var b = await _razor.CompileRenderStringAsync("offer", Template, new { Name = name });
            return Ok(a.Length + b.Length);
        }

        // The class comes from the app's own table.
        public IActionResult Handler(string kind)
        {
            if (!Handlers.TryGetValue(kind, out var type))
            {
                return NotFound();
            }
            return Ok(Activator.CreateInstance(type).ToString());
        }

        // Named in the code.
        public IActionResult Fixed(string kind)
        {
            var offer = Activator.CreateInstance(typeof(EmailOffer));
            var method = _prices.GetType().GetMethod(nameof(PriceBook.Current));
            return Ok(new { offer, price = method.Invoke(_prices, null), kind });
        }
    }

    public class Order
    {
        public int Quantity { get; set; }
    }
}
