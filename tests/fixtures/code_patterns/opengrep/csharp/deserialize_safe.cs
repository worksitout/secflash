// Sample for sf-cs-deserialize: must stay quiet. The type is written in the code or picked
// from the app's own table, and the loaders build only that type.
using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Xml.Serialization;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

namespace Shop.Controllers
{
    public class FeedController : Controller
    {
        private static readonly Dictionary<string, Type> Known = new Dictionary<string, Type>
        {
            ["order"] = typeof(OrderFeed),
            ["stock"] = typeof(StockFeed),
        };

        // The type is fixed: the body can only become an OrderFeed.
        [HttpPost]
        public IActionResult Orders()
        {
            var serializer = new XmlSerializer(typeof(OrderFeed));
            return Ok(serializer.Deserialize(Request.Body));
        }

        // The name is looked up in the app's own table; an unknown one is refused.
        [HttpPost]
        public IActionResult Any(string kind)
        {
            if (!Known.TryGetValue(kind, out var type))
            {
                return BadRequest();
            }
            var serializer = new XmlSerializer(type);
            return Ok(serializer.Deserialize(Request.Body));
        }

        [HttpPost]
        public IActionResult Listed(string kind)
        {
            if (!Known.ContainsKey(kind))
            {
                return BadRequest();
            }
            var serializer = new XmlSerializer(Type.GetType("Shop.Feeds." + kind));
            return Ok(serializer.Deserialize(Request.Body));
        }

        // JSON into a type named in the code.
        [HttpPost]
        public IActionResult FromJson([FromBody] string body)
        {
            var a = JsonConvert.DeserializeObject<OrderFeed>(body);
            var b = System.Text.Json.JsonSerializer.Deserialize<StockFeed>(body);
            var c = JsonConvert.DeserializeObject(body, typeof(OrderFeed));
            var d = System.Text.Json.JsonSerializer.Deserialize(body, typeof(StockFeed), new JsonSerializerOptions());
            return Ok(new { a, b, c, d });
        }
    }

    public class OrderFeed
    {
        public int Id { get; set; }
    }

    public class StockFeed
    {
        public int Count { get; set; }
    }
}
