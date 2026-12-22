using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Tenebris.Auth;

public sealed class TenebrisProfile
{
    [JsonPropertyName("client_id")] public string ClientId { get; set; } = "";
    [JsonPropertyName("server_host")] public string ServerHost { get; set; } = "";
    [JsonPropertyName("device_secret")] public string DeviceSecret { get; set; } = "";
    [JsonPropertyName("knock_secret")] public string KnockSecret { get; set; } = "";
    [JsonPropertyName("spa_port")] public int SpaPort { get; set; } = 61201;
    [JsonPropertyName("slot_seconds")] public int SlotSeconds { get; set; } = 30;
}

public sealed record TenebrisOpenResult(
    string Host,
    string Service,
    long Slot,
    int[] KnockPorts,
    int SpaPort,
    int DynamicPort,
    bool DryRun
);

public sealed class TenebrisClient
{
    public TenebrisProfile Profile { get; }

    public TenebrisClient(TenebrisProfile profile) => Profile = profile;

    public static TenebrisClient FromProfile(string path)
    {
        var json = File.ReadAllText(path, Encoding.UTF8);
        var prof = JsonSerializer.Deserialize<TenebrisProfile>(json)
            ?? throw new InvalidDataException("Invalid Tenebris profile JSON");
        if (prof.SpaPort <= 0) prof.SpaPort = 61201;
        if (prof.SlotSeconds <= 0) prof.SlotSeconds = 30;
        return new TenebrisClient(prof);
    }

    public static byte[] DeriveKnockKey(byte[] knockSecret) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, knockSecret, 32, null, Encoding.UTF8.GetBytes("knock-sequence-v1"));

    public static (byte[] SpaKey, byte[] DynKey) DeriveSpaKeys(byte[] deviceSecret)
    {
        var spaKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, deviceSecret, 32, null, Encoding.UTF8.GetBytes("spa-crypto-v1"));
        var dynKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, deviceSecret, 32, null, Encoding.UTF8.GetBytes("dynamic-port-v1"));
        return (spaKey, dynKey);
    }

    public static int[] ComputeKnockSequence(byte[] knockKey, long slot, int steps = 4)
    {
        var ports = new int[steps];
        var msg = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(msg.AsSpan(0, 8), (ulong)slot);
        for (int step = 0; step < steps; step++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(msg.AsSpan(8, 4), (uint)step);
            var digest = HMACSHA256.HashData(knockKey, msg);
            uint val = BinaryPrimitives.ReadUInt32BigEndian(digest.AsSpan(0, 4));
            ports[step] = 20000 + (int)(val % 40000);
        }
        return ports;
    }

    public static int ComputeDynamicPort(byte[] dynKey, long slot, string service = "admin")
    {
        var svcBytes = Encoding.UTF8.GetBytes(service);
        var msg = new byte[8 + svcBytes.Length];
        BinaryPrimitives.WriteUInt64BigEndian(msg.AsSpan(0, 8), (ulong)slot);
        svcBytes.CopyTo(msg, 8);
        var digest = HMACSHA256.HashData(dynKey, msg);
        uint val = BinaryPrimitives.ReadUInt32BigEndian(digest.AsSpan(0, 4));
        return 10000 + (int)(val % 50000);
    }

    public static byte[] BuildSpaPacket(string clientId, byte[] deviceSecret, string service, long? ts = null)
    {
        var cidBytes = Encoding.UTF8.GetBytes(clientId);
        if (cidBytes.Length < 1 || cidBytes.Length > 255)
            throw new ArgumentException("client_id UTF-8 length must be 1..255 bytes");

        var (spaKey, _) = DeriveSpaKeys(deviceSecret);
        var nonce = RandomNumberGenerator.GetBytes(12);
        long now = ts ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { ts = now, service, action = "open" }));

        var ct = new byte[payload.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(spaKey, 16))
        {
            aes.Encrypt(nonce, payload, ct, tag, cidBytes);
        }

        var packet = new byte[1 + cidBytes.Length + 12 + ct.Length + 16];
        packet[0] = (byte)cidBytes.Length;
        cidBytes.CopyTo(packet, 1);
        nonce.CopyTo(packet, 1 + cidBytes.Length);
        ct.CopyTo(packet, 1 + cidBytes.Length + 12);
        tag.CopyTo(packet, 1 + cidBytes.Length + 12 + ct.Length);
        return packet;
    }

    public TenebrisOpenResult Open(string service = "ssh", bool dryRun = false)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long slot = now / Profile.SlotSeconds;
        var devSec = Convert.FromHexString(Profile.DeviceSecret.Trim());
        var knockSec = Convert.FromHexString(Profile.KnockSecret.Trim());

        var knockKey = DeriveKnockKey(knockSec);
        var (_, dynKey) = DeriveSpaKeys(devSec);
        var knockPorts = ComputeKnockSequence(knockKey, slot);
        int dynPort = ComputeDynamicPort(dynKey, slot, service);
        var spaPacket = BuildSpaPacket(Profile.ClientId, devSec, service, now);

        if (!dryRun)
        {
            using var udp = new UdpClient();
            byte[] knockByte = { 1 };
            foreach (int port in knockPorts)
            {
                udp.Send(knockByte, knockByte.Length, Profile.ServerHost, port);
                Thread.Sleep(30);
            }
            Thread.Sleep(50);
            udp.Send(spaPacket, spaPacket.Length, Profile.ServerHost, Profile.SpaPort);
        }

        return new TenebrisOpenResult(Profile.ServerHost, service, slot, knockPorts, Profile.SpaPort, dynPort, dryRun);
    }
}
