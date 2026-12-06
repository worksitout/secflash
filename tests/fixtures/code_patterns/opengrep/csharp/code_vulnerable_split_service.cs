// Sample for sf-cs-code, second half of a two-file case: the class's name comes from
// code_vulnerable_split_controller.cs, and the marked line must be caught.
using System;

namespace Shop.Exports
{
    public static class Writers
    {
        public static object For(string format)
        {
            var type = Type.GetType("Shop.Exports." + format + "Writer");
            return Activator.CreateInstance(type); // expect: sf-cs-code
        }
    }
}
