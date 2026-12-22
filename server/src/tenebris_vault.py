#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tenebris Encrypted Device Secret Vault.
Stores per-device 256-bit secrets encrypted at rest with AES-256-GCM in SQLite.
"""

from contextlib import closing
import base64
import os
import secrets
import sqlite3
import time
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tenebris_crypto import (
    derive_ratchet_secret,
    generate_x25519_keypair,
    verify_ratchet_proof,
    x25519_shared_secret,
)

MASTER_KEY_FILE = "vault_master.key"
KNOCK_KEY_FILE = "knock_shared.key"
VAULT_DB_FILE = "devices.db"


class DeviceVault:
    def __init__(self, vault_dir: str):
        self.vault_dir = vault_dir
        self.master_key_path = os.path.join(vault_dir, MASTER_KEY_FILE)
        self.knock_key_path = os.path.join(vault_dir, KNOCK_KEY_FILE)
        self.db_path = os.path.join(vault_dir, VAULT_DB_FILE)

    def init_vault(self) -> tuple[str, bool]:
        """Initialize vault directory, master key, shared knock key, and SQLite schema."""
        os.makedirs(self.vault_dir, exist_ok=True)
        self._load_or_create_master_key()
        created_knock = False
        if not os.path.exists(self.knock_key_path):
            khex = secrets.token_bytes(32).hex()
            with open(self.knock_key_path, "w", encoding="utf-8") as f:
                f.write(khex + "\n")
            os.chmod(self.knock_key_path, 0o600)
            created_knock = True
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS devices (
                        client_id TEXT PRIMARY KEY,
                        label TEXT NOT NULL DEFAULT '',
                        nonce BLOB NOT NULL,
                        ciphertext BLOB NOT NULL,
                        prev_nonce BLOB,
                        prev_ciphertext BLOB,
                        status TEXT NOT NULL DEFAULT 'active',
                        epoch INTEGER NOT NULL DEFAULT 1,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    )
                    """
                )
                cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
                if "prev_nonce" not in cols:
                    conn.execute("ALTER TABLE devices ADD COLUMN prev_nonce BLOB")
                if "prev_ciphertext" not in cols:
                    conn.execute("ALTER TABLE devices ADD COLUMN prev_ciphertext BLOB")
        return self.get_knock_secret_hex(), created_knock

    def _load_or_create_master_key(self) -> bytes:
        if os.path.exists(self.master_key_path):
            with open(self.master_key_path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            return bytes.fromhex(raw)
        key = secrets.token_bytes(32)
        with open(self.master_key_path, "w", encoding="utf-8") as f:
            f.write(key.hex() + "\n")
        os.chmod(self.master_key_path, 0o600)
        return key

    def get_knock_secret_hex(self) -> str:
        if not os.path.exists(self.knock_key_path):
            self.init_vault()
        with open(self.knock_key_path, "r", encoding="utf-8") as f:
            return f.read().strip()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _encrypt_secret(self, client_id: str, secret_bytes: bytes) -> tuple[bytes, bytes]:
        mkey = self._load_or_create_master_key()
        nonce = os.urandom(12)
        ct = AESGCM(mkey).encrypt(nonce, secret_bytes, client_id.encode("utf-8"))
        return nonce, ct

    def _decrypt_secret(self, client_id: str, nonce: bytes, ct: bytes) -> bytes:
        mkey = self._load_or_create_master_key()
        return AESGCM(mkey).decrypt(nonce, ct, client_id.encode("utf-8"))

    def enroll_device(self, client_id: str, label: str = "") -> str:
        self.init_vault()
        sec = secrets.token_bytes(32)
        nonce, ct = self._encrypt_secret(client_id, sec)
        now = int(time.time())
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO devices (client_id, label, nonce, ciphertext, status, epoch, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'active', 1, ?, ?)
                    ON CONFLICT(client_id) DO UPDATE SET
                        label = COALESCE(NULLIF(excluded.label, ''), devices.label),
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        prev_nonce = NULL,
                        prev_ciphertext = NULL,
                        status = 'active',
                        epoch = devices.epoch + 1,
                        updated_at = excluded.updated_at
                    """,
                    (client_id, label, nonce, ct, now, now),
                )
        return sec.hex()

    def get_device_secret(self, client_id: str) -> Optional[bytes]:
        secrets_list = self.get_device_secrets(client_id)
        return secrets_list[0] if secrets_list else None

    def get_device_secrets(self, client_id: str) -> list[bytes]:
        if not os.path.exists(self.db_path):
            return []
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT nonce, ciphertext, prev_nonce, prev_ciphertext, status FROM devices WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if not row or row["status"] != "active":
            return []
        out = [self._decrypt_secret(client_id, row["nonce"], row["ciphertext"])]
        if row["prev_nonce"] and row["prev_ciphertext"]:
            try:
                out.append(self._decrypt_secret(client_id, row["prev_nonce"], row["prev_ciphertext"]))
            except Exception:
                pass
        return out

    def clear_prev_secret(self, client_id: str) -> None:
        if not os.path.exists(self.db_path):
            return
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "UPDATE devices SET prev_nonce = NULL, prev_ciphertext = NULL WHERE client_id = ?",
                    (client_id,),
                )

    def ratchet_device_ecdh(
        self,
        client_id: str,
        client_pub_b64: str,
        ts: int,
        proof_hex: str,
        auth_window: int = 60,
        now: Optional[int] = None,
    ) -> dict:
        if not os.path.exists(self.db_path):
            raise ValueError("Vault database not initialized")
        ref_now = int(time.time()) if now is None else int(now)
        if abs(ref_now - int(ts)) > auth_window:
            raise ValueError(f"Ratchet timestamp outside ±{auth_window}s window")

        try:
            client_pub_raw = base64.b64decode(client_pub_b64.strip(), validate=True)
        except Exception as exc:
            raise ValueError("Invalid base64 client_pub") from exc
        if len(client_pub_raw) != 32:
            raise ValueError("client_pub must be 32 raw X25519 bytes")

        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT nonce, ciphertext, status, epoch FROM devices WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if not row or row["status"] != "active":
                raise ValueError(f"Unknown or revoked client_id: {client_id}")

            cur_secret = self._decrypt_secret(client_id, row["nonce"], row["ciphertext"])
            if not verify_ratchet_proof(cur_secret, client_id, client_pub_raw, int(ts), proof_hex):
                raise PermissionError("Invalid ratchet HMAC proof")

            srv_priv_raw, srv_pub_raw = generate_x25519_keypair()
            shared_dh = x25519_shared_secret(srv_priv_raw, client_pub_raw)
            new_epoch = int(row["epoch"]) + 1
            new_secret = derive_ratchet_secret(cur_secret, shared_dh, client_id, new_epoch)
            new_nonce, new_ct = self._encrypt_secret(client_id, new_secret)

            with conn:
                conn.execute(
                    """
                    UPDATE devices
                    SET prev_nonce = nonce,
                        prev_ciphertext = ciphertext,
                        nonce = ?,
                        ciphertext = ?,
                        epoch = ?,
                        updated_at = ?
                    WHERE client_id = ?
                    """,
                    (new_nonce, new_ct, new_epoch, ref_now, client_id),
                )

        return {
            "ok": True,
            "client_id": client_id,
            "server_pub_b64": base64.b64encode(srv_pub_raw).decode("ascii"),
            "epoch": new_epoch,
        }

    def list_devices(self) -> list[dict]:
        if not os.path.exists(self.db_path):
            return []
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT client_id, label, status, epoch, created_at, updated_at FROM devices ORDER BY client_id"
            ).fetchall()
        return [dict(r) for r in rows]

    def rotate_device(self, client_id: str) -> Optional[str]:
        if not os.path.exists(self.db_path):
            return None
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT label FROM devices WHERE client_id = ?", (client_id,)).fetchone()
        if not row:
            return None
        return self.enroll_device(client_id, label=row["label"])

    def revoke_device(self, client_id: str) -> bool:
        if not os.path.exists(self.db_path):
            return False
        now = int(time.time())
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE devices SET status = 'revoked', updated_at = ? WHERE client_id = ?",
                    (now, client_id),
                )
                return cur.rowcount > 0

    def export_profile(self, client_id: str, server_host: str, spa_port: int = 61201, label: str = "") -> dict:
        sec_hex = self.enroll_device(client_id, label=label)
        return {
            "client_id": client_id,
            "server_host": server_host,
            "spa_port": int(spa_port),
            "device_secret": sec_hex,
            "knock_secret": self.get_knock_secret_hex(),
        }
