// Sample for sf-cs-shell, second half of a two-file case: the host comes from
// shell_vulnerable_split_controller.cs, and the marked line must be caught.
using System.Diagnostics;

namespace Shop.Uptime
{
    public static class Probe
    {
        public static int Reach(string host)
        {
            using var process = Process.Start("/bin/sh", "-c \"ping -c 1 " + host + "\""); // expect: sf-cs-shell
            process.WaitForExit();
            return process.ExitCode;
        }
    }
}
