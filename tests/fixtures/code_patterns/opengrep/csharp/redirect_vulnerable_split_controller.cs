// Sample for sf-cs-redirect, first half of a two-file case: the request is read here and
// handed on. The answer is made in redirect_vulnerable_split_service.cs, where it must be
// caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Campaigns
{
    public class CampaignsController : Controller
    {
        public IActionResult Click()
        {
            string target = Request.Query["target"];
            return Exits.Leave(target);
        }
    }
}
