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
#if ONEVPN_TUN_FAMILY
                    if (File.Exists(file + ".check-family"))
                    {
                        var prefs = new Preferences { Transport = Transport.Tun };
                        // A v6 source exists but connectivity hints only report v4.
                        var limited = new AddressPolicy(true, false) { Source6 = true };
                        var dual = new AddressPolicy(true, true);
                        var force6 = profile with { Family = TunFamily.Dual };
                        var force4 = profile with { Family = TunFamily.V4 };
                        void Render(string kind, Profile item, AddressPolicy path)
                        {
                            var result = Configuration.Build(item, prefs, network: path);
                            File.WriteAllText($"{file}.win.{kind}.tun", result.Yaml);
                        }
                        Render("limited-auto", profile, limited);
                        Render("limited-dual", force6, limited);
                        Render("forced-v4", force4, dual);
                        void MustReject(Profile item, AddressPolicy path, string reason)
                        {
                            try { Configuration.Build(item, prefs, network: path); }
                            catch (UserError error) when (error.Message == reason) { return; }
                            throw new InvalidDataException("Accepted unsupported address family");
                        }
                        MustReject(force6, new AddressPolicy(true, false), AddressPlan.Needs6);
                        MustReject(force4, new AddressPolicy(false, true), AddressPlan.Needs4);
                    }
#endif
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
