// Careful version: the check stays on where data changes; a page that only reads may skip it.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    [AutoValidateAntiforgeryToken]
    public class CarefulProfileController : Controller
    {
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ChangeEmail(string email)
        {
            return RedirectToAction("Index");
        }

        [HttpGet]
        [IgnoreAntiforgeryToken]
        public IActionResult Preview(int id)
        {
            return View();
        }

        // [IgnoreAntiforgeryToken] on a POST would let another site submit this form.
        [HttpPost]
        public IActionResult Save(ProfileForm form)
        {
            return View();
        }
    }
}
