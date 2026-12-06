// Sample for sf-cs-redirect, second half of a two-file case: the address comes from
// redirect_vulnerable_split_controller.cs, and the marked line must be caught.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Campaigns
{
    public static class Exits
    {
        public static IActionResult Leave(string target)
        {
            return new RedirectResult(target); // expect: sf-cs-redirect
        }
    }
}
