#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tenebris Stealth Auth Gate Daemon.
Listens for Stage 1 TOTP UDP knocks and Stage 2 AES-256-GCM SPA packets,
then opens the requested service via the configured firewall backend.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import signal
import socket
import sqlite3
import ssl
import struct
import threading
import time
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 compatibility
    import tomli as tomllib

from tenebris_crypto import (
    DEFAULT_AUTH_WINDOW_SECONDS,
    DEFAULT_KNOCK_STEPS,
    DEFAULT_SLOT_SECONDS,
    compute_dynamic_port,
    compute_knock_sequence,
    derive_knock_key,
    derive_spa_keys,
    parse_spa_packet_ex,
)
from tenebris_fw import FirewallBackend, create_backend
from tenebris_vault import DeviceVault


def log_event(event: str, **kwargs):
    rec = {"ts": int(time.time()), "event": event, **kwargs}
    print(json.dumps(rec, ensure_ascii=False), flush=True)


class ReplayDB:
    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(db_path, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS nonces (
                client_id TEXT NOT NULL,
                nonce BLOB NOT NULL,
                timestamp INTEGER NOT NULL,
                PRIMARY KEY (client_id, nonce)
            );
            """
        )

    def check_and_store(self, client_id: str, nonce: bytes, ts: int) -> bool:
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE;")
            cur.execute("SELECT 1 FROM nonces WHERE client_id = ? AND nonce = ?;", (client_id, nonce))
            if cur.fetchone():
                self.conn.execute("ROLLBACK;")
                return False
            cur.execute(
                "INSERT INTO nonces (client_id, nonce, timestamp) VALUES (?, ?, ?);",
                (client_id, nonce, int(ts)),
            )
            cur.execute("COMMIT;")
            return True
        except sqlite3.Error:
            self.conn.execute("ROLLBACK;")
            return False

    def purge_older_than(self, cutoff_ts: int):
        try:
            self.conn.execute("DELETE FROM nonces WHERE timestamp < ?;", (int(cutoff_ts),))
        except sqlite3.Error:
            pass

    def close(self):
        self.conn.close()


class TenebrisEngine:
    """Core stateful Knock+SPA processor (decoupled from socket transport for testability)."""

    def __init__(
        self,
        vault: DeviceVault,
        replay_db: ReplayDB,
        fw_backend: FirewallBackend,
        services: dict,
        spa_port: int = 61201,
        slot_seconds: int = DEFAULT_SLOT_SECONDS,
        auth_window: int = DEFAULT_AUTH_WINDOW_SECONDS,
        knock_steps: int = DEFAULT_KNOCK_STEPS,
    ):
        self.vault = vault
        self.replay_db = replay_db
        self.fw = fw_backend
        self.services = services
        self.spa_port = spa_port
        self.slot_seconds = slot_seconds
        self.auth_window = auth_window
        self.knock_steps = knock_steps
        self.knock_progress: dict[str, tuple[int, float]] = {}
        self.authorized_knocks: dict[str, float] = {}

    def _valid_sequences(self, now: float) -> list[list[int]]:
        knock_key = derive_knock_key(bytes.fromhex(self.vault.get_knock_secret_hex()))
        cur_slot = int(now // self.slot_seconds)
        return [
            compute_knock_sequence(knock_key, cur_slot + delta, self.knock_steps)
            for delta in (-1, 0, 1)
        ]

    def process_udp(self, src_ip: str, dst_port: int, payload: bytes, now: float | None = None) -> bool:
        t = time.time() if now is None else now

        # Stage 2: SPA packet on spa_port
        if dst_port == self.spa_port:
            auth_exp = self.authorized_knocks.get(src_ip, 0.0)
            if t > auth_exp:
                log_event("spa_rejected_no_knock", src_ip=src_ip)
                return False
            try:
                client_id, nonce, data, matched_secret, secret_idx = parse_spa_packet_ex(
                    payload,
                    secret_lookup=self.vault.get_device_secrets,
                    now=int(t),
                    auth_window=self.auth_window,
                )
            except ValueError as exc:
                log_event("spa_rejected_crypto", src_ip=src_ip, reason=str(exc))
                return False

            if not self.replay_db.check_and_store(client_id, nonce, int(data["ts"])):
                log_event("spa_rejected_replay", src_ip=src_ip, client_id=client_id)
                return False

            if secret_idx == 0:
                self.vault.clear_prev_secret(client_id)

            svc_name = str(data.get("service", "")).strip()
            svc = self.services.get(svc_name)
            if not svc:
                log_event("spa_rejected_unknown_service", src_ip=src_ip, client_id=client_id, service=svc_name)
                return False

            set_name = str(svc["set_name"])
            ttl = int(svc.get("ttl_seconds", 60))
            dyn_port = None
            if bool(svc.get("dynamic_port", False)):
                _, dyn_key = derive_spa_keys(matched_secret)
                dyn_port = compute_dynamic_port(dyn_key, int(t // self.slot_seconds), svc_name)
            cmd = self.fw.allow_ip(set_name, src_ip, ttl, dyn_port=dyn_port)
            self.authorized_knocks.pop(src_ip, None)
            log_event("spa_allowed", src_ip=src_ip, client_id=client_id, service=svc_name, ttl=ttl, dynamic_port=dyn_port, cmd=" ".join(cmd))
            return True

        # Stage 1: TOTP UDP knock progression
        step_idx, exp = self.knock_progress.get(src_ip, (0, 0.0))
        if t > exp:
            step_idx = 0

        seqs = self._valid_sequences(t)
        if any(dst_port == seq[step_idx] for seq in seqs):
            next_step = step_idx + 1
            if next_step >= self.knock_steps:
                self.knock_progress.pop(src_ip, None)
                self.authorized_knocks[src_ip] = t + self.auth_window
                log_event("knock_completed", src_ip=src_ip)
            else:
                self.knock_progress[src_ip] = (next_step, t + 10.0)
        elif any(dst_port == seq[0] for seq in seqs):
            self.knock_progress[src_ip] = (1, t + 10.0)
        return False


def _detect_default_iface() -> str:
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 2 and cols[1] == "00000000":
                    return cols[0]
    except Exception:
        pass
    return "eth0"


def _run_raw_sniffer(engine: TenebrisEngine, iface: str, stop_flag: dict):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    if iface and iface != "any":
        sock.bind((iface, 0))
    sock.settimeout(1.0)
    last_purge = time.time()
    while not stop_flag["stop"]:
        try:
            raw, _ = sock.recvfrom(4096)
        except TimeoutError:
            if time.time() - last_purge > 60:
                engine.replay_db.purge_older_than(int(time.time()) - 120)
                last_purge = time.time()
            continue
        if len(raw) < 42:
            continue
        eth_proto = struct.unpack("!H", raw[12:14])[0]
        if eth_proto != 0x0800:
            continue
        ihl = (raw[14] & 0x0F) * 4
        if raw[23] != 17 or len(raw) < 14 + ihl + 8:
            continue
        src_ip = socket.inet_ntoa(raw[26:30])
        udp_off = 14 + ihl
        _, dst_port, udp_len, _ = struct.unpack("!HHHH", raw[udp_off : udp_off + 8])
        payload = raw[udp_off + 8 : udp_off + udp_len]
        engine.process_udp(src_ip, dst_port, payload)
    sock.close()


def _run_udp_socket(engine: TenebrisEngine, stop_flag: dict):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", engine.spa_port))
    sock.settimeout(1.0)
    while not stop_flag["stop"]:
        try:
            data, (src_ip, _) = sock.recvfrom(4096)
            engine.process_udp(src_ip, engine.spa_port, data)
        except TimeoutError:
            continue
    sock.close()


def start_ratchet_server(vault: DeviceVault, ratchet_cfg: dict) -> ThreadingHTTPServer:
    """Start optional HTTP/HTTPS X25519 ratchet endpoint in a daemon thread."""
    host = str(ratchet_cfg.get("listen_host", "127.0.0.1"))
    port = int(ratchet_cfg.get("listen_port", 61202))
    auth_window = int(ratchet_cfg.get("auth_window_seconds", 60))

    class RatchetHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, status: int, body: dict):
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if self.path != "/v1/ratchet":
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 16384:
                    self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                    return
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                cid = str(req.get("client_id", "")).strip()
                pub = str(req.get("client_pub_b64", "")).strip()
                ts = int(req.get("ts", 0))
                proof = str(req.get("proof", "")).strip()
                if not all([cid, pub, ts, proof]):
                    self._send_json(400, {"ok": False, "error": "Missing required fields"})
                    return
                res = vault.ratchet_device_ecdh(cid, pub, ts, proof, auth_window=auth_window)
                log_event("ratchet_completed", client_id=cid, epoch=res["epoch"], src_ip=self.client_address[0])
                self._send_json(200, res)
            except PermissionError as exc:
                log_event("ratchet_rejected", reason=str(exc), src_ip=self.client_address[0])
                self._send_json(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})

    httpd = ThreadingHTTPServer((host, port), RatchetHandler)
    tls_cert = str(ratchet_cfg.get("tls_cert", "")).strip()
    tls_key = str(ratchet_cfg.get("tls_key", "")).strip()
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    log_event("ratchet_server_started", host=host, port=httpd.server_address[1], tls=bool(tls_cert and tls_key))
    return httpd


def main():
    parser = argparse.ArgumentParser(description="Tenebris Stealth Auth Gate Daemon")
    parser.add_argument("--config", default="/etc/tenebris/tenebris.toml", help="Path to tenebris.toml")
    parser.add_argument("--dry-run", action="store_true", help="Log firewall commands without executing them")
    parser.add_argument("--udp-only", action="store_true", help="Bind UDP SPA socket only (no AF_PACKET raw sniffer)")
    args = parser.parse_args()

    with open(args.config, "rb") as f:
        cfg = tomllib.load(f)

    srv = cfg.get("server", {})
    fw_cfg = cfg.get("firewall", {})
    services = cfg.get("services", {})

    vault = DeviceVault(str(srv.get("vault_dir", "/etc/tenebris")))
    vault.init_vault()
    replay_db = ReplayDB(str(srv.get("replay_db", "/var/lib/tenebris/replay.db")))
    fw_backend = create_backend(fw_cfg, force_dry_run=args.dry_run)

    engine = TenebrisEngine(
        vault=vault,
        replay_db=replay_db,
        fw_backend=fw_backend,
        services=services,
        spa_port=int(srv.get("spa_port", 61201)),
        slot_seconds=int(srv.get("slot_seconds", DEFAULT_SLOT_SECONDS)),
        auth_window=int(srv.get("auth_window_seconds", DEFAULT_AUTH_WINDOW_SECONDS)),
        knock_steps=int(srv.get("knock_steps", DEFAULT_KNOCK_STEPS)),
    )

    iface = str(srv.get("listen_interface", "auto"))
    if iface == "auto":
        iface = _detect_default_iface()

    stop_flag = {"stop": False}

    def _sig(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    ratchet_cfg = cfg.get("ratchet", {})
    ratchet_httpd = None
    if bool(ratchet_cfg.get("enabled", False)):
        ratchet_httpd = start_ratchet_server(vault, ratchet_cfg)

    log_event("tenebrisd_started", iface=iface, spa_port=engine.spa_port, dry_run=args.dry_run, udp_only=args.udp_only, ratchet_enabled=bool(ratchet_httpd))
    try:
        if args.udp_only or not hasattr(socket, "AF_PACKET"):
            _run_udp_socket(engine, stop_flag)
        else:
            _run_raw_sniffer(engine, iface, stop_flag)
    finally:
        if ratchet_httpd is not None:
            ratchet_httpd.shutdown()
            ratchet_httpd.server_close()
        replay_db.close()


if __name__ == "__main__":
    main()
