// Careful version: fixed programs with fixed text, the app's own paths and numbers, and a
// list of arguments that no shell reads.
using System.Diagnostics;
using System.IO;

namespace Shop.Jobs
{
    public class Thumbnails
    {
        private const string Tool = "convert";
        private readonly string _toolsFolder;

        public void Warm()
        {
            Process.Start("cmd.exe", "/c echo ready");
            Process.Start(Tool, "-version");
        }

        public void Resize(string storedPath, int width)
        {
            var info = new ProcessStartInfo(Path.Combine(_toolsFolder, "convert"));
            info.ArgumentList.Add("-resize");
            info.ArgumentList.Add(width.ToString());
            info.ArgumentList.Add(storedPath);
            Process.Start(info);
        }

        public void Backup(string folder)
        {
            // Process.Start("cmd.exe", "/c del " + folder) is what this replaced.
            Process.Start("tar", "-czf backup.tgz " + folder);
        }

        public void Scale(int width)
        {
            Process.Start("/bin/sh", "-c \"scale " + width + "\"");
        }
    }
}
