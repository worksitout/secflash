// Sample for sf-cs-ssrf, first half of a two-file case: the request is read here and handed
// on. The address is fetched in ssrf_vulnerable_split_service.cs, where it must be caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Avatars
{
    public class AvatarsController : Controller
    {
        public IActionResult Import()
        {
            string address = Request.Query["address"];
            return Ok(AvatarFetcher.Size(address));
        }
    }
}
