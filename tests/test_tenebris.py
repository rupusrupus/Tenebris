#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for Tenebris standalone Knock+SPA auth gate."""

import base64
import json
import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_DIR = os.path.join(ROOT, "server", "src")
CLIENT_DIR = os.path.join(ROOT, "client", "cli")
PY_SDK_DIR = os.path.join(ROOT, "client", "sdk", "python")
for d in (SERVER_DIR, CLIENT_DIR, PY_SDK_DIR):
    if d not in sys.path:
        sys.path.insert(0, d)

from tenebris import TenebrisClient as SdkClient, TenebrisProfile  # noqa: E402
from tenebris_crypto import (  # noqa: E402
    build_spa_packet,
    compute_dynamic_port,
    compute_knock_sequence,
    compute_ratchet_proof,
    derive_knock_key,
    derive_ratchet_secret,
    derive_spa_keys,
    generate_x25519_keypair,
    parse_spa_packet,
    x25519_shared_secret,
)
from tenebris_fw import DryRunBackend, validate_ip  # noqa: E402
from tenebris_vault import DeviceVault  # noqa: E402
from tenebrisd import ReplayDB, TenebrisEngine, start_ratchet_server  # noqa: E402
from tenebris_knock import send_knock_and_spa  # noqa: E402


class TestTenebris(unittest.TestCase):
    def test_knock_sequence_determinism(self):
        k1 = derive_knock_key(b"\x11" * 32)
        k2 = derive_knock_key(b"\x11" * 32)
        seq1 = compute_knock_sequence(k1, 58800000)
        seq2 = compute_knock_sequence(k2, 58800000)
        self.assertEqual(seq1, seq2)
        self.assertEqual(len(seq1), 4)
        self.assertTrue(all(20000 <= p < 60000 for p in seq1))
        self.assertNotEqual(seq1, compute_knock_sequence(k1, 58800001))

    def test_spa_roundtrip_and_tamper_rejection(self):
        sec = b"\x22" * 32
        now = 1764675000
        pkt = build_spa_packet("laptop_01", sec, "ssh", ts=now)
        cid, nonce, data = parse_spa_packet(pkt, lambda c: sec if c == "laptop_01" else None, now=now + 3)
        self.assertEqual(cid, "laptop_01")
        self.assertEqual(len(nonce), 12)
        self.assertEqual(data["service"], "ssh")

        # Tampered ciphertext must fail AEAD check
        bad_pkt = pkt[:-1] + bytes([pkt[-1] ^ 0xFF])
        with self.assertRaises(ValueError):
            parse_spa_packet(bad_pkt, lambda c: sec, now=now)

        # Outside timestamp window must fail
        with self.assertRaises(ValueError):
            parse_spa_packet(pkt, lambda c: sec, now=now + 60)

    def test_vault_lifecycle_and_engine_replay_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = DeviceVault(tmp)
            knock_hex, created = vault.init_vault()
            self.assertTrue(created)
            self.assertEqual(len(knock_hex), 64)

            prof = vault.export_profile("pc_01", server_host="203.0.113.10")
            self.assertEqual(len(prof["device_secret"]), 64)
            self.assertIsNotNone(vault.get_device_secret("pc_01"))

            replay = ReplayDB(os.path.join(tmp, "replay.db"))
            fw = DryRunBackend()
            services = {"ssh": {"set_name": "allowed_ssh", "ttl_seconds": 60}}
            engine = TenebrisEngine(vault, replay, fw, services)

            now = int(time.time())
            slot = now // 30
            kports = compute_knock_sequence(derive_knock_key(bytes.fromhex(knock_hex)), slot)
            src_ip = "198.51.100.42"

            # Stage 1: 4 knocks
            for p in kports:
                self.assertFalse(engine.process_udp(src_ip, p, b"\x01", now=now))

            # Stage 2: valid SPA
            pkt = build_spa_packet("pc_01", bytes.fromhex(prof["device_secret"]), "ssh", ts=now)
            self.assertTrue(engine.process_udp(src_ip, 61201, pkt, now=now))
            self.assertEqual(len(fw.recorded), 1)
            self.assertIn("{ 198.51.100.42 timeout 60s }", fw.recorded[0])

            # Replay same packet after re-knocking must be rejected
            for p in kports:
                engine.process_udp(src_ip, p, b"\x01", now=now + 1)
            self.assertFalse(engine.process_udp(src_ip, 61201, pkt, now=now + 1))

            # Rotate & revoke
            new_sec = vault.rotate_device("pc_01")
            self.assertNotEqual(new_sec, prof["device_secret"])
            self.assertTrue(vault.revoke_device("pc_01"))
            self.assertIsNone(vault.get_device_secret("pc_01"))
            replay.close()

    def test_dynamic_port_option_and_ttl(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = DeviceVault(tmp)
            knock_hex, _ = vault.init_vault()
            prof = vault.export_profile("pc_dyn", server_host="203.0.113.10")

            replay = ReplayDB(os.path.join(tmp, "replay.db"))
            fw = DryRunBackend()
            services = {"admin": {"set_name": "allowed_admin", "ttl_seconds": 3600, "dynamic_port": True}}
            engine = TenebrisEngine(vault, replay, fw, services)

            now = int(time.time())
            slot = now // 30
            kports = compute_knock_sequence(derive_knock_key(bytes.fromhex(knock_hex)), slot)
            src_ip = "198.51.100.77"
            for p in kports:
                engine.process_udp(src_ip, p, b"\x01", now=now)

            pkt = build_spa_packet("pc_dyn", bytes.fromhex(prof["device_secret"]), "admin", ts=now)
            self.assertTrue(engine.process_udp(src_ip, 61201, pkt, now=now))
            self.assertEqual(len(fw.recorded), 1)
            _, dyn_key = derive_spa_keys(bytes.fromhex(prof["device_secret"]))
            expected_port = compute_dynamic_port(dyn_key, slot, "admin")
            self.assertIn(f"{{ 198.51.100.77 . {expected_port} timeout 3600s }}", fw.recorded[0])

            cli_res = send_knock_and_spa(
                host="203.0.113.10",
                client_id="pc_dyn",
                device_secret_hex=prof["device_secret"],
                knock_secret_hex=knock_hex,
                service="admin",
                dry_run=True,
            )
            self.assertTrue(10000 <= cli_res["dynamic_port"] < 60000)
            replay.close()

    def test_python_sdk_matches_vectors_and_server(self):
        vec_path = os.path.join(ROOT, "tests", "vectors.json")
        with open(vec_path, "r", encoding="utf-8") as f:
            vec = json.load(f)
        knock_sec = base64.b64decode(vec["knock_secret_b64"])
        dev_sec = base64.b64decode(vec["device_secret_b64"])
        kkey = derive_knock_key(knock_sec)
        _, dkey = derive_spa_keys(dev_sec)
        self.assertEqual(compute_knock_sequence(kkey, vec["slot"]), vec["expected_knock_ports"])
        self.assertEqual(compute_dynamic_port(dkey, vec["slot"], vec["service"]), vec["expected_dynamic_port"])

        sdk = SdkClient(
            TenebrisProfile(
                client_id="sdk_01",
                server_host="203.0.113.10",
                device_secret=dev_sec.hex(),
                knock_secret=knock_sec.hex(),
            )
        )
        res = sdk.open("admin", dry_run=True)
        self.assertEqual(len(res["knock_ports"]), 4)
        self.assertTrue(10000 <= res["dynamic_port"] < 60000)

    def test_fw_validation_and_client_dry_run(self):
        self.assertEqual(validate_ip("203.0.113.10"), "203.0.113.10")
        with self.assertRaises(ValueError):
            validate_ip("203.0.113.10; rm -rf /")

        _, dyn_key = derive_spa_keys(b"\x33" * 32)
        p = compute_dynamic_port(dyn_key, 12345, "admin")
        self.assertTrue(10000 <= p < 60000)

        res = send_knock_and_spa(
            host="203.0.113.10",
            client_id="laptop_01",
            device_secret_hex="44" * 32,
            knock_secret_hex="55" * 32,
            service="ssh",
            dry_run=True,
        )
        self.assertTrue(res["dry_run"])
        self.assertEqual(len(res["knock_ports"]), 4)

    def test_optional_x25519_ratchet_and_grace_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = DeviceVault(tmp)
            knock_hex, _ = vault.init_vault()
            prof = vault.export_profile("rat_01", server_host="127.0.0.1")
            prof_path = os.path.join(tmp, "profile.json")
            with open(prof_path, "w", encoding="utf-8") as f:
                json.dump(prof, f)

            httpd = start_ratchet_server(vault, {"listen_host": "127.0.0.1", "listen_port": 0})
            try:
                port = httpd.server_address[1]
                url = f"http://127.0.0.1:{port}/v1/ratchet"

                # Invalid proof rejected
                _, c_pub = generate_x25519_keypair()
                with self.assertRaises(PermissionError):
                    vault.ratchet_device_ecdh("rat_01", base64.b64encode(c_pub).decode("ascii"), int(time.time()), "00" * 32)

                # Valid HTTP ratchet via SDK + profile persistence
                old_sec = bytes.fromhex(prof["device_secret"])
                sdk = SdkClient.from_profile(prof_path)
                r_res = sdk.ratchet(ratchet_url=url, save_profile_path=prof_path)
                self.assertEqual(r_res["epoch"], 2)
                new_sec = bytes.fromhex(sdk.profile.device_secret)
                self.assertNotEqual(old_sec, new_sec)
                with open(prof_path, "r", encoding="utf-8") as f:
                    self.assertEqual(json.load(f)["device_secret"], new_sec.hex())

                # Grace window: old secret still accepted once before new secret clears it
                replay = ReplayDB(os.path.join(tmp, "replay.db"))
                fw = DryRunBackend()
                engine = TenebrisEngine(vault, replay, fw, {"ssh": {"set_name": "allowed_ssh", "ttl_seconds": 60}})
                now = int(time.time())
                kports = compute_knock_sequence(derive_knock_key(bytes.fromhex(knock_hex)), now // 30)

                for p in kports:
                    engine.process_udp("198.51.100.88", p, b"\x01", now=now)
                self.assertTrue(engine.process_udp("198.51.100.88", 61201, build_spa_packet("rat_01", old_sec, "ssh", ts=now), now=now))

                # New secret succeeds and clears prev_secret
                for p in kports:
                    engine.process_udp("198.51.100.88", p, b"\x01", now=now + 1)
                self.assertTrue(engine.process_udp("198.51.100.88", 61201, build_spa_packet("rat_01", new_sec, "ssh", ts=now + 1), now=now + 1))

                # Old secret now rejected
                for p in kports:
                    engine.process_udp("198.51.100.88", p, b"\x01", now=now + 2)
                self.assertFalse(engine.process_udp("198.51.100.88", 61201, build_spa_packet("rat_01", old_sec, "ssh", ts=now + 2), now=now + 2))
                replay.close()
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
