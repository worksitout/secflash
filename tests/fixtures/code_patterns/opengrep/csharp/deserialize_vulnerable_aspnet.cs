// Sample for sf-cs-deserialize (ASP.NET Core and classic ASP.NET): must be caught on the
// marked lines. Either the request names the type a loader is made for, or request data goes
// into a loader that builds whatever classes the data names.
using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.Json;
using System.Xml.Serialization;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

namespace Shop.Controllers
{
    public class ImportController : Controller
    {
        // The visitor names the class the XML is turned into.
        [HttpPost]
        public IActionResult Xml(string typeName)
        {
            var serializer = new XmlSerializer(Type.GetType(typeName)); // expect: sf-cs-deserialize
            return Ok(serializer.Deserialize(Request.Body));
        }

        [HttpPost]
        public IActionResult Contract()
        {
            var kind = Type.GetType(Request.Headers["X-Kind"]);
            var serializer = new DataContractSerializer(kind); // expect: sf-cs-deserialize
            return Ok(serializer.ReadObject(Request.Body));
        }

        [HttpPost]
        public IActionResult WithJsonNet(string kind, [FromBody] string body)
        {
            var made = JsonConvert.DeserializeObject(body, Type.GetType(kind)); // expect: sf-cs-deserialize
            return Ok(made);
        }

        [HttpPost]
        public IActionResult WithSystemJson(string kind, [FromBody] string body)
        {
            var type = Type.GetType(kind);
            return Ok(JsonSerializer.Deserialize(body, type)); // expect: sf-cs-deserialize
        }

        // Request data handed to BinaryFormatter.
        [HttpPost]
        public IActionResult Binary()
        {
            var formatter = new BinaryFormatter();
            var cart = formatter.Deserialize(Request.Body); // expect: sf-cs-deserialize
            return Ok(cart);
        }

        public IActionResult FromCookie()
        {
            var bytes = Convert.FromBase64String(Request.Cookies["cart"]);
            using var stream = new MemoryStream(bytes);
            var cart = new BinaryFormatter().Deserialize(stream); // expect: sf-cs-deserialize
            return Ok(cart);
        }
    }
}
