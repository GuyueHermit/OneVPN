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
                if (File.Exists(f.FullName + ".link"))
                {
                    var parsed = ImportLink.Parse(File.ReadAllText(f.FullName + ".link"));
                    if (parsed.Title != "OneVPN" || parsed.Url != File.ReadAllText(f.FullName + ".url"))
                        throw new InvalidDataException("OneVPN link changed");
                }
                foreach (var phase in new[] { "", ".next" })
                {
                    var file = f.FullName + phase;
                    if (phase.Length > 0)
                    {
                        if (!File.Exists(file)) break;
                        profile = profile with { Body = File.ReadAllText(file) };
                    }
                    foreach (var name in new[] { "ipv4", "ipv6", "dual" })
                    foreach (var tun in new[] { true, false })
                    {
                        var family = new AddressPolicy(name != "ipv6", name != "ipv4");
                        var prefs = new Preferences { Transport = tun ? Transport.Tun : Transport.Local };
                        var built = Configuration.Build(profile, prefs, network: family);
                        var mode = tun ? "tun" : "local";
                        File.WriteAllText($"{file}.win.{name}.{mode}", built.Yaml);
                    }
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
