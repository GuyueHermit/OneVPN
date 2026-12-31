package test.onevpn.probe;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;

/** Test app for the disposable Android guest. No access to the VPN app's files. */
public final class Run extends Activity {
    private static final String V4 = "198.51.100.55";
    private static final String V6 = "2001:db8:72::55";
    private static final int PORT = 18088;
    private static final int LIMIT = 7000;
    private static final String BAD = "unexpected";

    static String verify(String text, String unique) {
        for (String label : new String[]{"direct", "proxy", "other"}) {
            if ((label + "-" + unique).equals(text)) return label;
        }
        return BAD;
    }

    static String request(String id, String host) {
        try (Socket s = new Socket()) {
            s.setSoTimeout(LIMIT);
            s.connect(new InetSocketAddress(host, PORT), LIMIT);
            String authority = V6.equals(host) ? "[" + host + "]" : host;
            String get = "GET /" + id + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n";
            s.getOutputStream().write(get.getBytes(StandardCharsets.US_ASCII));
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
            String code = in.readLine();
            if (code == null || !code.contains(" 200 ")) return BAD;
            for (int line = 0; line < 90; line++) {
                if ("".equals(in.readLine())) return verify(in.readLine(), id);
            }
            return BAD;
        } catch (Exception e) {
            return e.getClass().getSimpleName();
        }
    }

    static String datagram(String id, String host) {
        try (DatagramSocket s = new DatagramSocket()) {
            s.setSoTimeout(LIMIT);
            s.connect(InetAddress.getByName(host), PORT);
            byte[] bin = id.getBytes(StandardCharsets.US_ASCII);
            s.send(new DatagramPacket(bin, bin.length));
            DatagramPacket p = new DatagramPacket(new byte[160], 160);
            s.receive(p);
            return verify(new String(p.getData(), 0, p.getLength(), StandardCharsets.US_ASCII), id);
        } catch (Exception e) {
            return e.getClass().getSimpleName();
        }
    }

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        String id = getIntent().getStringExtra("label");
        if (id == null || !id.matches("[0-9a-f]{20}")) {
            finish();
            return;
        }
        String host = getIntent().getBooleanExtra("ipv6", false) ? V6 : V4;
        TextView view = new TextView(this);
        view.setText("OneVPN test · sending two requests");
        setContentView(view);
        new Thread(() -> {
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                Future<String> tcp = pool.submit(() -> request(id, host));
                Future<String> udp = pool.submit(() -> datagram(id, host));
                String report = id + " " + tcp.get() + " " + udp.get();
                try (FileOutputStream f = openFileOutput("result", MODE_PRIVATE)) {
                    f.write(report.getBytes(StandardCharsets.US_ASCII));
                }
            } catch (Exception e) {
                // A stale result cannot pass the caller's unique label check.
                android.util.Log.e("Probe", "No report", e);
            } finally {
                pool.shutdownNow();
                runOnUiThread(() -> finish());
            }
        }).start();
    }
}
