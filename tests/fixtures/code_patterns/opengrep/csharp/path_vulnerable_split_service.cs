// Sample for sf-cs-path, second half of a two-file case: the name comes from
// path_vulnerable_split_controller.cs, and the marked line must be caught.
using System.IO;

namespace Shop.Manuals
{
    public static class ManualShelf
    {
        private const string Root = "/var/shop/manuals";

        public static string Take(string name)
        {
            return File.ReadAllText(Path.Combine(Root, name)); // expect: sf-cs-path
        }
    }
}
