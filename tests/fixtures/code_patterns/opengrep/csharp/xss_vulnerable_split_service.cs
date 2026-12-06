// Sample for sf-cs-xss, second half of a two-file case: the label comes from
// xss_vulnerable_split_controller.cs, and the marked line must be caught.
using Microsoft.AspNetCore.Html;

namespace Shop.Badges
{
    public static class BadgeMaker
    {
        public static HtmlString Make(string label)
        {
            return new HtmlString("<span class=\"badge\">" + label + "</span>"); // expect: sf-cs-xss
        }
    }
}
