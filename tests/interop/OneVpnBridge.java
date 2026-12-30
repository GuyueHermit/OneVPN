// Compile with the unmodified Android sources from a pinned OneClash release.
// Only the pure profile renderer is exercised. Never start VpnService.
package app.oneclash;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

public final class OneVpnBridge {
    public static void main(String[] args) {
        try (var inputs = Files.newDirectoryStream(Path.of(args[0]), "*.input")) {
            for (Path file : inputs) {
                Profile profile = new Profile();
                profile.title = "Lab";
                Store.State settings = new Store.State();
                for (String phase : new String[] {"", ".next"}) {
                    Path current = Path.of(file + phase);
                    if (!Files.exists(current)) break;
                    profile.body = Files.readString(current);
                    for (NetworkPath path : new NetworkPath[] {NetworkPath.IPV4, NetworkPath.IPV6, NetworkPath.DUAL}) {
                        for (boolean tunnel : new boolean[] {true, false}) {
                            String text = Config.build(profile, settings, 0, "", tunnel, path);
                            String suffix = path.name().toLowerCase(Locale.ROOT) + (tunnel ? ".tun" : ".local");
                            Files.writeString(Path.of(current + ".android." + suffix), text);
                        }
                    }
                }
            }
        } catch (Throwable error) {
            System.err.println(error.getClass().getSimpleName());
            for (StackTraceElement frame : error.getStackTrace()) {
                if (frame.getClassName().startsWith("app.oneclash.")) {
                    System.err.println(frame.getClassName() + " line " + frame.getLineNumber());
                }
            }
            System.exit(1);
        }
    }
}
