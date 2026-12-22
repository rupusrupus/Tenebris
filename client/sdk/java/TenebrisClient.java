import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-dependency Java SDK (JDK 17+) for Tenebris 2-stage stealth auth gate.
 */
public final class TenebrisClient {

    public record Profile(String clientId, String serverHost, String deviceSecret, String knockSecret, int spaPort, int slotSeconds) {}
    public record OpenResult(String host, String service, long slot, int[] knockPorts, int spaPort, int dynamicPort, boolean dryRun) {}

    private final Profile profile;

    public TenebrisClient(Profile profile) {
        this.profile = profile;
    }

    public static TenebrisClient fromProfile(Path path) throws Exception {
        String json = Files.readString(path, StandardCharsets.UTF_8);
        String cid = extractJsonString(json, "client_id");
        String host = extractJsonString(json, "server_host");
        String devSec = extractJsonString(json, "device_secret");
        String knockSec = extractJsonString(json, "knock_secret");
        int spaPort = extractJsonInt(json, "spa_port", 61201);
        int slotSec = extractJsonInt(json, "slot_seconds", 30);
        return new TenebrisClient(new Profile(cid, host, devSec, knockSec, spaPort, slotSec));
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] info) throws Exception {
        Mac prkMac = Mac.getInstance("HmacSHA256");
        prkMac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = prkMac.doFinal(ikm);

        Mac expMac = Mac.getInstance("HmacSHA256");
        expMac.init(new SecretKeySpec(prk, "HmacSHA256"));
        expMac.update(info);
        expMac.update((byte) 1);
        return Arrays.copyOf(expMac.doFinal(), 32);
    }

    public static byte[] deriveKnockKey(byte[] knockSecret) throws Exception {
        return hkdfSha256(knockSecret, "knock-sequence-v1".getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] deriveSpaKey(byte[] deviceSecret) throws Exception {
        return hkdfSha256(deviceSecret, "spa-crypto-v1".getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] deriveDynKey(byte[] deviceSecret) throws Exception {
        return hkdfSha256(deviceSecret, "dynamic-port-v1".getBytes(StandardCharsets.UTF_8));
    }

    public static int[] computeKnockSequence(byte[] knockKey, long slot, int steps) throws Exception {
        int[] ports = new int[steps];
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(knockKey, "HmacSHA256"));
        for (int step = 0; step < steps; step++) {
            byte[] msg = ByteBuffer.allocate(12).putLong(slot).putInt(step).array();
            byte[] digest = mac.doFinal(msg);
            long val = Integer.toUnsignedLong(ByteBuffer.wrap(digest, 0, 4).getInt());
            ports[step] = 20000 + (int) (val % 40000L);
        }
        return ports;
    }

    public static int computeDynamicPort(byte[] dynKey, long slot, String service) throws Exception {
        byte[] svcBytes = service.getBytes(StandardCharsets.UTF_8);
        byte[] msg = ByteBuffer.allocate(8 + svcBytes.length).putLong(slot).put(svcBytes).array();
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(dynKey, "HmacSHA256"));
        byte[] digest = mac.doFinal(msg);
        long val = Integer.toUnsignedLong(ByteBuffer.wrap(digest, 0, 4).getInt());
        return 10000 + (int) (val % 50000L);
    }

    public static byte[] buildSpaPacket(String clientId, byte[] deviceSecret, String service, long ts) throws Exception {
        byte[] cidBytes = clientId.getBytes(StandardCharsets.UTF_8);
        if (cidBytes.length < 1 || cidBytes.length > 255) {
            throw new IllegalArgumentException("client_id UTF-8 length must be 1..255 bytes");
        }
        byte[] spaKey = deriveSpaKey(deviceSecret);
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);

        String json = "{\"ts\":" + ts + ",\"service\":\"" + service + "\",\"action\":\"open\"}";
        byte[] payload = json.getBytes(StandardCharsets.UTF_8);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(spaKey, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(cidBytes);
        byte[] ct = cipher.doFinal(payload);

        ByteBuffer out = ByteBuffer.allocate(1 + cidBytes.length + 12 + ct.length);
        out.put((byte) cidBytes.length);
        out.put(cidBytes);
        out.put(nonce);
        out.put(ct);
        return out.array();
    }

    public OpenResult open(String service, boolean dryRun) throws Exception {
        long now = Instant.now().getEpochSecond();
        long slot = now / profile.slotSeconds();
        byte[] devSec = hexToBytes(profile.deviceSecret());
        byte[] knockSec = hexToBytes(profile.knockSecret());
        byte[] knockKey = deriveKnockKey(knockSec);
        byte[] dynKey = deriveDynKey(devSec);
        int[] knockPorts = computeKnockSequence(knockKey, slot, 4);
        int dynPort = computeDynamicPort(dynKey, slot, service);
        byte[] spaPacket = buildSpaPacket(profile.clientId(), devSec, service, now);

        if (!dryRun) {
            InetAddress addr = InetAddress.getByName(profile.serverHost());
            try (DatagramSocket sock = new DatagramSocket()) {
                byte[] one = new byte[]{1};
                for (int p : knockPorts) {
                    sock.send(new DatagramPacket(one, 1, addr, p));
                    Thread.sleep(30);
                }
                Thread.sleep(50);
                sock.send(new DatagramPacket(spaPacket, spaPacket.length, addr, profile.spaPort()));
            }
        }
        return new OpenResult(profile.serverHost(), service, slot, knockPorts, profile.spaPort(), dynPort, dryRun);
    }

    private static byte[] hexToBytes(String hex) {
        String s = hex.trim();
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String extractJsonString(String json, String key) {
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : "";
    }

    private static int extractJsonInt(String json, String key, int def) {
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\d+)").matcher(json);
        return m.find() ? Integer.parseInt(m.group(1)) : def;
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && "--verify-vectors".equals(args[0])) {
            String json = Files.readString(Path.of(args[1]), StandardCharsets.UTF_8);
            byte[] knockSec = Base64.getDecoder().decode(extractJsonString(json, "knock_secret_b64"));
            byte[] devSec = Base64.getDecoder().decode(extractJsonString(json, "device_secret_b64"));
            long slot = extractJsonInt(json, "slot", 0);
            String service = extractJsonString(json, "service");
            int expDyn = extractJsonInt(json, "expected_dynamic_port", -1);

            byte[] kkey = deriveKnockKey(knockSec);
            byte[] dkey = deriveDynKey(devSec);
            int[] ports = computeKnockSequence(kkey, slot, 4);
            int dyn = computeDynamicPort(dkey, slot, service);

            if (!Base64.getEncoder().encodeToString(kkey).equals(extractJsonString(json, "expected_knock_key_b64"))) {
                throw new AssertionError("knock_key mismatch");
            }
            if (dyn != expDyn) {
                throw new AssertionError("dynamic_port mismatch: " + dyn + " != " + expDyn);
            }
            System.out.println("[PASS] Java SDK verified against vectors.json ports=" + Arrays.toString(ports) + " dyn=" + dyn);
        }
    }
}
