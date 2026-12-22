"""Self-contained Tenebris Python client SDK."""

import base64
from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import os
import socket
import ssl
import struct
import time
from typing import Optional
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_knock_key(knock_secret: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"knock-sequence-v1").derive(knock_secret)


def derive_spa_keys(device_secret: bytes) -> tuple[bytes, bytes]:
    spa_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"spa-crypto-v1").derive(device_secret)
    dyn_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"dynamic-port-v1").derive(device_secret)
    return spa_key, dyn_key


def compute_knock_sequence(knock_key: bytes, slot: int, steps: int = 4) -> list[int]:
    ports = []
    for step in range(steps):
        msg = struct.pack(">QI", slot, step)
        digest = hmac.new(knock_key, msg, hashlib.sha256).digest()
        val = struct.unpack(">I", digest[:4])[0]
        ports.append(20000 + (val % 40000))
    return ports


def compute_dynamic_port(dyn_key: bytes, slot: int, service: str = "admin") -> int:
    msg = struct.pack(">Q", slot) + service.encode("utf-8")
    digest = hmac.new(dyn_key, msg, hashlib.sha256).digest()
    val = struct.unpack(">I", digest[:4])[0]
    return 10000 + (val % 50000)


def build_spa_packet(client_id: str, device_secret: bytes, service: str, ts: Optional[int] = None) -> bytes:
    cid_bytes = client_id.encode("utf-8")
    if not (1 <= len(cid_bytes) <= 255):
        raise ValueError("client_id UTF-8 length must be 1..255 bytes")
    spa_key, _ = derive_spa_keys(device_secret)
    nonce = os.urandom(12)
    payload = json.dumps(
        {"ts": int(time.time()) if ts is None else int(ts), "service": service, "action": "open"},
        separators=(",", ":"),
    ).encode("utf-8")
    ct = AESGCM(spa_key).encrypt(nonce, payload, cid_bytes)
    return bytes([len(cid_bytes)]) + cid_bytes + nonce + ct


@dataclass(frozen=True)
class TenebrisProfile:
    client_id: str
    server_host: str
    device_secret: str
    knock_secret: str
    spa_port: int = 61201
    slot_seconds: int = 30
    ratchet_url: str = ""

    @classmethod
    def from_file(cls, path: str) -> "TenebrisProfile":
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return cls(
            client_id=str(d["client_id"]),
            server_host=str(d["server_host"]),
            device_secret=str(d["device_secret"]),
            knock_secret=str(d["knock_secret"]),
            spa_port=int(d.get("spa_port", 61201)),
            slot_seconds=int(d.get("slot_seconds", 30)),
            ratchet_url=str(d.get("ratchet_url", "")),
        )


class TenebrisClient:
    """Embeddable client for opening protected services via Tenebris."""

    def __init__(self, profile: TenebrisProfile):
        self.profile = profile

    @classmethod
    def from_profile(cls, path: str) -> "TenebrisClient":
        return cls(TenebrisProfile.from_file(path))

    def open(self, service: str = "ssh", dry_run: bool = False) -> dict:
        now = int(time.time())
        slot = now // self.profile.slot_seconds
        dev_bytes = bytes.fromhex(self.profile.device_secret.strip())
        knock_bytes = bytes.fromhex(self.profile.knock_secret.strip())

        knock_key = derive_knock_key(knock_bytes)
        _, dyn_key = derive_spa_keys(dev_bytes)
        knock_ports = compute_knock_sequence(knock_key, slot)
        dyn_port = compute_dynamic_port(dyn_key, slot, service)
        spa_pkt = build_spa_packet(self.profile.client_id, dev_bytes, service, ts=now)

        if not dry_run:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for p in knock_ports:
                    sock.sendto(b"\x01", (self.profile.server_host, p))
                    time.sleep(0.03)
                time.sleep(0.05)
                sock.sendto(spa_pkt, (self.profile.server_host, self.profile.spa_port))
            finally:
                sock.close()

        return {
            "host": self.profile.server_host,
            "service": service,
            "slot": slot,
            "knock_ports": knock_ports,
            "spa_port": self.profile.spa_port,
            "dynamic_port": dyn_port,
            "dry_run": dry_run,
        }

    def ratchet(self, ratchet_url: str = "", verify_tls: bool = True, save_profile_path: str = "") -> dict:
        """Perform optional X25519 key ratchet against the server's /v1/ratchet endpoint."""
        url = (ratchet_url or self.profile.ratchet_url).strip()
        if not url:
            raise ValueError("ratchet_url is required for key ratchet")

        cur_sec = bytes.fromhex(self.profile.device_secret.strip())
        priv = X25519PrivateKey.generate()
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ts = int(time.time())
        proof = hmac.new(cur_sec, f"{self.profile.client_id}:{ts}:".encode("utf-8") + pub_raw, hashlib.sha256).hexdigest()

        body = json.dumps(
            {
                "client_id": self.profile.client_id,
                "client_pub_b64": base64.b64encode(pub_raw).decode("ascii"),
                "ts": ts,
                "proof": proof,
            }
        ).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        ctx = None
        if url.lower().startswith("https://") and not verify_tls:
            ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "Ratchet failed")

        srv_pub_raw = base64.b64decode(res["server_pub_b64"])
        new_epoch = int(res["epoch"])
        shared_dh = priv.exchange(X25519PublicKey.from_public_bytes(srv_pub_raw))
        info = f"tenebris-ratchet-v1:{self.profile.client_id}:{new_epoch}".encode("utf-8")
        new_sec = HKDF(algorithm=hashes.SHA256(), length=32, salt=cur_sec, info=info).derive(shared_dh)
        new_sec_hex = new_sec.hex()

        self.profile = replace(self.profile, device_secret=new_sec_hex)
        if save_profile_path:
            with open(save_profile_path, "r", encoding="utf-8") as f:
                prof_data = json.load(f)
            prof_data["device_secret"] = new_sec_hex
            tmp = save_profile_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(prof_data, f, indent=2)
                f.write("\n")
            os.replace(tmp, save_profile_path)

        return {"ok": True, "client_id": self.profile.client_id, "epoch": new_epoch}
