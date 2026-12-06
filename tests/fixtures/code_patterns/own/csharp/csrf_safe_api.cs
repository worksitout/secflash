// Careful version: an API that signs callers in with a token in a header has no cookie for
// another site to ride on, so skipping the anti-forgery check there changes nothing.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Api
{
    [ApiController]
    [Route("api/orders")]
    [IgnoreAntiforgeryToken]
    public class OrdersApiController : ControllerBase
    {
        [HttpPost]
        public IActionResult Create(OrderRequest order)
        {
            return Ok();
        }
    }
}
