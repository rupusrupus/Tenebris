#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tenebris Cryptographic Primitives (HKDF-SHA256 + HMAC-SHA256 + AES-256-GCM).
Shared between server daemon and standalone clients.
"""

import hashlib
import hmac
import json
import os
import struct
import time
from typing import Callable, Optional, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DEFAULT_SLOT_SECONDS = 30
DEFAULT_AUTH_WINDOW_SECONDS = 15
DEFAULT_KNOCK_STEPS = 4


def derive_knock_key(knock_secret: bytes) -> bytes:
    """Derive 32-byte key for Stage 1 TOTP port knocking."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"knock-sequence-v1").derive(knock_secret)


def derive_spa_keys(device_secret: bytes) -> tuple[bytes, bytes]:
    """Derive (spa_key, dyn_port_key) from a 32-byte per-device secret."""
    spa_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"spa-crypto-v1").derive(device_secret)
    dyn_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"dynamic-port-v1").derive(device_secret)
    return spa_key, dyn_key


def generate_x25519_keypair() -> tuple[bytes, bytes]:
    """Generate an ephemeral X25519 (private_raw_32b, public_raw_32b) keypair."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def x25519_shared_secret(priv_raw: bytes, peer_pub_raw: bytes) -> bytes:
    """Compute 32-byte X25519 shared secret from raw 32-byte keys."""
    priv = X25519PrivateKey.from_private_bytes(priv_raw)
    peer_pub = X25519PublicKey.from_public_bytes(peer_pub_raw)
    return priv.exchange(peer_pub)


def derive_ratchet_secret(current_secret: bytes, shared_dh: bytes, client_id: str, new_epoch: int) -> bytes:
    """Derive the next 32-byte device secret via HKDF-SHA256."""
    info = f"tenebris-ratchet-v1:{client_id}:{int(new_epoch)}".encode("utf-8")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=current_secret, info=info).derive(shared_dh)


def compute_ratchet_proof(current_secret: bytes, client_id: str, client_pub_raw: bytes, ts: int) -> str:
    """Compute HMAC-SHA256 possession proof binding client_id, timestamp, and ephemeral X25519 public key."""
    msg = f"{client_id}:{int(ts)}:".encode("utf-8") + client_pub_raw
    return hmac.new(current_secret, msg, hashlib.sha256).hexdigest()


def verify_ratchet_proof(current_secret: bytes, client_id: str, client_pub_raw: bytes, ts: int, proof_hex: str) -> bool:
    """Verify HMAC-SHA256 possession proof in constant time."""
    expected = compute_ratchet_proof(current_secret, client_id, client_pub_raw, ts)
    return hmac.compare_digest(expected, str(proof_hex or "").strip().lower())


def compute_knock_sequence(knock_key: bytes, slot: int, steps: int = DEFAULT_KNOCK_STEPS) -> list[int]:
    """Compute the deterministic UDP port sequence (20000..59999) for a time slot."""
    ports = []
    for step in range(steps):
        msg = struct.pack(">QI", slot, step)
        digest = hmac.new(knock_key, msg, hashlib.sha256).digest()
        val = struct.unpack(">I", digest[:4])[0]
        ports.append(20000 + (val % 40000))
    return ports


def compute_dynamic_port(dyn_key: bytes, slot: int, service: str = "admin") -> int:
    """Derive an optional dynamic service port (10000..59999) for a time slot."""
    msg = struct.pack(">Q", slot) + service.encode("utf-8")
    digest = hmac.new(dyn_key, msg, hashlib.sha256).digest()
    val = struct.unpack(">I", digest[:4])[0]
    return 10000 + (val % 50000)


def build_spa_packet(
    client_id: str,
    device_secret: bytes,
    service: str,
    ts: Optional[int] = None,
    action: str = "open",
) -> bytes:
    """Encrypt and frame a Stage 2 SPA UDP packet."""
    cid_bytes = client_id.encode("utf-8")
    if not (1 <= len(cid_bytes) <= 255):
        raise ValueError("client_id UTF-8 length must be 1..255 bytes")

    spa_key, _ = derive_spa_keys(device_secret)
    nonce = os.urandom(12)
    payload = json.dumps(
        {"ts": int(time.time()) if ts is None else int(ts), "service": service, "action": action},
        separators=(",", ":"),
    ).encode("utf-8")
    ct = AESGCM(spa_key).encrypt(nonce, payload, cid_bytes)
    return bytes([len(cid_bytes)]) + cid_bytes + nonce + ct


def parse_spa_packet_ex(
    packet: bytes,
    secret_lookup: Callable[[str], Union[Optional[bytes], list[bytes]]],
    now: Optional[int] = None,
    auth_window: int = DEFAULT_AUTH_WINDOW_SECONDS,
) -> tuple[str, bytes, dict, bytes, int]:
    """
    Decrypt and validate a Stage 2 SPA packet (supports primary + grace previous secret).
    Returns (client_id, nonce, payload_dict, matched_secret, secret_index).
    Raises ValueError on any validation failure.
    """
    if len(packet) < 1 + 1 + 12 + 16:
        raise ValueError("Packet too short")
    cid_len = packet[0]
    if cid_len == 0 or len(packet) < 1 + cid_len + 12 + 16:
        raise ValueError("Malformed client_id length")

    cid_bytes = packet[1 : 1 + cid_len]
    client_id = cid_bytes.decode("utf-8")
    nonce = packet[1 + cid_len : 1 + cid_len + 12]
    ct = packet[1 + cid_len + 12 :]

    raw_secrets = secret_lookup(client_id)
    if raw_secrets is None:
        candidates: list[bytes] = []
    elif isinstance(raw_secrets, (bytes, bytearray)):
        candidates = [bytes(raw_secrets)]
    else:
        candidates = [bytes(s) for s in raw_secrets if s and len(s) == 32]

    if not candidates or any(len(s) != 32 for s in candidates):
        raise ValueError(f"Unknown or revoked client_id: {client_id}")

    plain = None
    matched_secret = b""
    matched_idx = -1
    for idx, sec in enumerate(candidates):
        spa_key, _ = derive_spa_keys(sec)
        try:
            plain = AESGCM(spa_key).decrypt(nonce, ct, cid_bytes)
            matched_secret = sec
            matched_idx = idx
            break
        except Exception:
            continue

    if plain is None:
        raise ValueError("AEAD decryption/authentication failed")

    try:
        data = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid SPA JSON payload") from exc

    ts = int(data.get("ts", 0))
    ref_now = int(time.time()) if now is None else int(now)
    if abs(ref_now - ts) > auth_window:
        raise ValueError(f"Timestamp outside ±{auth_window}s window (ts={ts}, now={ref_now})")

    return client_id, nonce, data, matched_secret, matched_idx


def parse_spa_packet(
    packet: bytes,
    secret_lookup: Callable[[str], Union[Optional[bytes], list[bytes]]],
    now: Optional[int] = None,
    auth_window: int = DEFAULT_AUTH_WINDOW_SECONDS,
) -> tuple[str, bytes, dict]:
    """
    Decrypt and validate a Stage 2 SPA packet.
    Returns (client_id, nonce, payload_dict); raises ValueError on any validation failure.
    """
    client_id, nonce, data, _, _ = parse_spa_packet_ex(
        packet, secret_lookup=secret_lookup, now=now, auth_window=auth_window
    )
    return client_id, nonce, data
