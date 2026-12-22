import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";

export function deriveKnockKey(knockSecret) {
  return Buffer.from(crypto.hkdfSync("sha256", knockSecret, Buffer.alloc(0), Buffer.from("knock-sequence-v1"), 32));
}

export function deriveSpaKeys(deviceSecret) {
  const spaKey = Buffer.from(crypto.hkdfSync("sha256", deviceSecret, Buffer.alloc(0), Buffer.from("spa-crypto-v1"), 32));
  const dynKey = Buffer.from(crypto.hkdfSync("sha256", deviceSecret, Buffer.alloc(0), Buffer.from("dynamic-port-v1"), 32));
  return { spaKey, dynKey };
}

export function computeKnockSequence(knockKey, slot, steps = 4) {
  const ports = [];
  for (let step = 0; step < steps; step++) {
    const msg = Buffer.alloc(12);
    msg.writeBigUInt64BE(BigInt(slot), 0);
    msg.writeUInt32BE(step, 8);
    const digest = crypto.createHmac("sha256", knockKey).update(msg).digest();
    ports.push(20000 + (digest.readUInt32BE(0) % 40000));
  }
  return ports;
}

export function computeDynamicPort(dynKey, slot, service = "admin") {
  const slotBuf = Buffer.alloc(8);
  slotBuf.writeBigUInt64BE(BigInt(slot), 0);
  const msg = Buffer.concat([slotBuf, Buffer.from(service, "utf8")]);
  const digest = crypto.createHmac("sha256", dynKey).update(msg).digest();
  return 10000 + (digest.readUInt32BE(0) % 50000);
}

export function buildSpaPacket(clientId, deviceSecret, service, ts = Math.floor(Date.now() / 1000)) {
  const cidBytes = Buffer.from(clientId, "utf8");
  if (cidBytes.length < 1 || cidBytes.length > 255) throw new Error("Invalid client_id length");
  const { spaKey } = deriveSpaKeys(deviceSecret);
  const nonce = crypto.randomBytes(12);
  const payload = Buffer.from(JSON.stringify({ ts, service, action: "open" }), "utf8");
  const cipher = crypto.createCipheriv("aes-256-gcm", spaKey, nonce);
  cipher.setAAD(cidBytes);
  const ct = Buffer.concat([cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([Buffer.from([cidBytes.length]), cidBytes, nonce, ct]);
}

function sendUdp(sock, buf, port, host) {
  return new Promise((resolve, reject) => {
    sock.send(buf, port, host, (err) => (err ? reject(err) : resolve()));
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class TenebrisClient {
  constructor(profile) {
    this.profile = { spa_port: 61201, slot_seconds: 30, ...profile };
  }

  static fromProfile(path) {
    return new TenebrisClient(JSON.parse(fs.readFileSync(path, "utf8")));
  }

  async open(service = "ssh", { dryRun = false } = {}) {
    const now = Math.floor(Date.now() / 1000);
    const slot = Math.floor(now / this.profile.slot_seconds);
    const devSecret = Buffer.from(this.profile.device_secret.trim(), "hex");
    const knockSecret = Buffer.from(this.profile.knock_secret.trim(), "hex");
    const knockKey = deriveKnockKey(knockSecret);
    const { dynKey } = deriveSpaKeys(devSecret);
    const knockPorts = computeKnockSequence(knockKey, slot);
    const dynamicPort = computeDynamicPort(dynKey, slot, service);
    const spaPacket = buildSpaPacket(this.profile.client_id, devSecret, service, now);

    if (!dryRun) {
      const sock = dgram.createSocket("udp4");
      try {
        for (const p of knockPorts) {
          await sendUdp(sock, Buffer.from([1]), p, this.profile.server_host);
          await sleep(30);
        }
        await sleep(50);
        await sendUdp(sock, spaPacket, this.profile.spa_port, this.profile.server_host);
      } finally {
        sock.close();
      }
    }

    return {
      host: this.profile.server_host,
      service,
      slot,
      knock_ports: knockPorts,
      spa_port: this.profile.spa_port,
      dynamic_port: dynamicPort,
      dry_run: dryRun,
    };
  }
}
