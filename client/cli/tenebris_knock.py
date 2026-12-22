#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tenebris Standalone Client (Stage 1 TOTP Knock + Stage 2 AES-256-GCM SPA).
Works on Windows, macOS, and Linux with Python 3 + cryptography.
"""

import argparse
import json
import os
import socket
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SDK_PY_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "sdk", "python"))
SERVER_SRC_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "..", "server", "src"))
for d in (SERVER_SRC_DIR, SDK_PY_DIR):
    if os.path.isdir(d) and d not in sys.path:
        sys.path.insert(0, d)

try:
    from tenebris_crypto import (  # noqa: E402
        DEFAULT_SLOT_SECONDS,
        build_spa_packet,
        compute_dynamic_port,
        compute_knock_sequence,
        derive_knock_key,
        derive_spa_keys,
    )
except ImportError:
    from tenebris.client import (  # noqa: E402
        build_spa_packet,
        compute_dynamic_port,
        compute_knock_sequence,
        derive_knock_key,
        derive_spa_keys,
    )
    DEFAULT_SLOT_SECONDS = 30

try:
    from tenebris.client import TenebrisClient, TenebrisProfile  # noqa: E402
except ImportError:
    TenebrisClient = None
    TenebrisProfile = None


def send_knock_and_spa(
    host: str,
    client_id: str,
    device_secret_hex: str,
    knock_secret_hex: str,
    service: str,
    spa_port: int = 61201,
    slot_seconds: int = DEFAULT_SLOT_SECONDS,
    dry_run: bool = False,
) -> dict:
    now = int(time.time())
    slot = now // slot_seconds
    dev_sec_bytes = bytes.fromhex(device_secret_hex.strip())
    knock_key = derive_knock_key(bytes.fromhex(knock_secret_hex.strip()))
    knock_ports = compute_knock_sequence(knock_key, slot)
    _, dyn_key = derive_spa_keys(dev_sec_bytes)
    dyn_port = compute_dynamic_port(dyn_key, slot, service)
    spa_packet = build_spa_packet(client_id, dev_sec_bytes, service, ts=now)

    if not dry_run:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for p in knock_ports:
                sock.sendto(b"\x01", (host, p))
                time.sleep(0.03)
            time.sleep(0.05)
            sock.sendto(spa_packet, (host, spa_port))
        finally:
            sock.close()

    return {
        "host": host,
        "service": service,
        "slot": slot,
        "knock_ports": knock_ports,
        "spa_port": spa_port,
        "dynamic_port": dyn_port,
        "spa_bytes": len(spa_packet),
        "dry_run": dry_run,
    }


def main():
    parser = argparse.ArgumentParser(description="Tenebris Knock+SPA Client")
    parser.add_argument("--profile", default="", help="Path to profile.json")
    parser.add_argument("--host", default="", help="Server IP or hostname")
    parser.add_argument("--client-id", default="", help="Client ID")
    parser.add_argument("--device-secret", default="", help="Per-device 64-hex secret")
    parser.add_argument("--knock-secret", default="", help="Shared 64-hex knock secret")
    parser.add_argument("--spa-port", type=int, default=0, help="SPA UDP port (default 61201)")
    parser.add_argument("--service", default="ssh", help="Service name configured on server (e.g. ssh, wg, admin)")
    parser.add_argument("--dry-run", action="store_true", help="Compute packets without sending UDP datagrams")
    parser.add_argument("--ratchet", action="store_true", help="Perform optional X25519 key ratchet after/instead of knock")
    parser.add_argument("--ratchet-url", default="", help="Override ratchet endpoint URL (e.g. https://host:61202/v1/ratchet)")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification for self-signed ratchet endpoint")
    args = parser.parse_args()

    prof = {}
    if args.profile:
        with open(args.profile, "r", encoding="utf-8") as f:
            prof = json.load(f)

    host = args.host or prof.get("server_host", "")
    client_id = args.client_id or prof.get("client_id", "")
    dev_sec = args.device_secret or prof.get("device_secret", "")
    knock_sec = args.knock_secret or prof.get("knock_secret", "")
    spa_port = args.spa_port or int(prof.get("spa_port", 61201))
    ratchet_url = args.ratchet_url or prof.get("ratchet_url", "")

    if not all([host, client_id, len(dev_sec) == 64, len(knock_sec) == 64]):
        parser.error("Provide --profile or valid --host, --client-id, --device-secret (64 hex), --knock-secret (64 hex)")

    res = send_knock_and_spa(
        host=host,
        client_id=client_id,
        device_secret_hex=dev_sec,
        knock_secret_hex=knock_sec,
        service=args.service,
        spa_port=spa_port,
        dry_run=args.dry_run,
    )
    if args.ratchet and not args.dry_run:
        if TenebrisClient is None or TenebrisProfile is None:
            parser.error("Tenebris Python SDK is required for --ratchet")
        sdk = TenebrisClient(
            TenebrisProfile(
                client_id=client_id,
                server_host=host,
                device_secret=dev_sec,
                knock_secret=knock_sec,
                spa_port=spa_port,
                ratchet_url=ratchet_url,
            )
        )
        res["ratchet"] = sdk.ratchet(
            ratchet_url=ratchet_url,
            verify_tls=not args.insecure,
            save_profile_path=args.profile,
        )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
