// Sample for the anti-forgery and request-validation rules, in a classic MVC controller.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class ProfileController : Controller
    {
        [HttpPost]
        [IgnoreAntiforgeryToken] // expect: own-cs-csrf-ignore
        public IActionResult ChangeEmail(string email)
        {
            return RedirectToAction("Index");
        }

        [IgnoreAntiforgeryToken(Order = 1001)] // expect: own-cs-csrf-ignore
        [HttpDelete("{id}")]
        public IActionResult Remove(int id)
        {
            return NoContent();
        }

        [HttpPost]
        [ValidateInput(false)] // expect: own-cs-validation-off
        public ActionResult SaveBio(string bio)
        {
            return View();
        }
    }
}
