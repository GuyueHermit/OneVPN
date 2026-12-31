package test.onevpn.probe;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Arrays;

/** Query the Android-x86 lab VPN's DNS listener. Only synthetic test names. */
public final class Query {
    private static String resolve(String label, int type) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        for (int value : new int[] {4201, 256, 1, 0, 0, 0}) out.writeShort(value);
        for (String part : new String[] {label, "remote", "example"}) {
            out.writeByte(part.length());
            out.writeBytes(part);
        }
        out.writeByte(0);
        out.writeShort(type);
        out.writeShort(1);
        byte[] query = buffer.toByteArray();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(4000);
            socket.connect(InetAddress.getByName("198.18.0.2"), 53);
            socket.send(new DatagramPacket(query, query.length));
            byte[] data = new byte[2048];
            DatagramPacket response = new DatagramPacket(data, data.length);
            socket.receive(response);
            int n = response.getLength();
            if (n < query.length || data[0] != query[0] || data[1] != query[1] || (data[2] & 0x82) != 0x80
                    || (data[3] & 15) != 0 || data[4] != 0 || data[5] != 1 || data[6] != 0
                    || !Arrays.equals(Arrays.copyOfRange(data, 12, query.length),
                                      Arrays.copyOfRange(query, 12, query.length))) {
                throw new IllegalArgumentException("unexpected DNS response");
            }
            if (data[7] == 0) return "none";
            int i = query.length;
            if (i + 12 > n || data[7] != 1) throw new IllegalArgumentException("unexpected answer count");
            if ((data[i] & 255) == 192 && data[i + 1] == 12) i += 2;
            else if (Arrays.equals(Arrays.copyOfRange(data, 12, query.length - 4),
                                   Arrays.copyOfRange(data, i, i + query.length - 16))) i += query.length - 16;
            else throw new IllegalArgumentException("unexpected owner");
            int size = type == 1 ? 4 : 16;
            if (i + 10 + size > n || data[i] != 0 || data[i + 1] != type || data[i + 2] != 0
                    || data[i + 3] != 1 || data[i + 8] != 0 || data[i + 9] != size) {
                throw new IllegalArgumentException("unexpected record");
            }
            return InetAddress.getByAddress(Arrays.copyOfRange(data, i + 10, i + 10 + size)).getHostAddress();
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !args[0].matches("[a-z][a-z0-9-]{0,39}")
                || !NetworkInterface.getByInetAddress(InetAddress.getByName("172.23.71.15")).getName().equals("wlan0")
                || !NetworkInterface.getByInetAddress(InetAddress.getByName("198.18.0.1")).getName().equals("tun0")) {
            throw new IllegalArgumentException("isolated Android test network required");
        }
        System.out.println(args[0] + " " + resolve(args[0], 1) + " " + resolve(args[0], 28));
    }
}
