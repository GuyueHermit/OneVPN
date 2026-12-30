// Compile inside an isolated copy of the pinned OneClash.Tests project.
// File-only renderer. No UI, service, network adapter or user profile is opened.
using System.IO;
using OneClash.Engine;

namespace OneClash.Tests;

internal static class OneVpnBridge
{
    public static int Main(string[] args)
    {
        try
        {
            var dir = new DirectoryInfo(args.Single());
            foreach (var f in dir.GetFiles("*.input"))
            {
                var profile = new Profile { Title = "Lab", Body = File.ReadAllText(f.FullName) };
                foreach (var name in new[] { "ipv4", "ipv6", "dual" })
                foreach (var tun in new[] { true, false })
                {
                    var family = new AddressPolicy(name != "ipv6", name != "ipv4");
                    var prefs = new Preferences { Transport = tun ? Transport.Tun : Transport.Local };
                    var built = Configuration.Build(profile, prefs, network: family);
                    var mode = tun ? "tun" : "local";
                    File.WriteAllText($"{f.FullName}.win.{name}.{mode}", built.Yaml);
                }
            }
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().Name);
            return 1;
        }
    }
}
