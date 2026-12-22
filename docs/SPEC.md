# Tenebris Protocol Specification (v1.0)

## 1. Overview
Tenebris authenticates a client in two sequential UDP stages before inserting the client's source IP into a time-limited firewall allow-list (`nftables` set or `ipset`):

1. **Stage 1 — TOTP Dynamic 4-Port UDP Knock**
2. **Stage 2 — Authenticated Encrypted SPA Packet (AES-256-GCM)**

---

## 2. Cryptographic Key Derivation
All keys are derived using **HKDF-SHA256** (`salt = None`):

- `knock_key = HKDF-SHA256(ikm = knock_secret_bytes, info = b"knock-sequence-v1", length = 32)`
- `spa_key   = HKDF-SHA256(ikm = device_secret_bytes, info = b"spa-crypto-v1", length = 32)`
- `dyn_key   = HKDF-SHA256(ikm = device_secret_bytes, info = b"dynamic-port-v1", length = 32)` *(optional dynamic target port)*

Where `knock_secret_bytes` and `device_secret_bytes` are 32-byte (256-bit) raw secrets (encoded as 64-char hex in configs).

---

## 3. Stage 1: TOTP Dynamic Knock Sequence
- Time slot: `slot = floor(unix_timestamp / slot_seconds)` (default `slot_seconds = 30`).
- Server accepts `slot - 1`, `slot`, and `slot + 1` to tolerate minor clock drift.
- For `step in [0, 1, 2, 3]`:
  - `digest = HMAC-SHA256(knock_key, struct.pack(">QI", slot, step))`
  - `port = 20000 + (uint32_be(digest[:4]) % 40000)` (range `20000..59999`)
- Client sends 4 minimal UDP datagrams to these 4 ports in order.
- Server records progress per source IP with a short expiration window (`15s`).

---

## 4. Stage 2: SPA Packet Format (Wire Layout)
Sent to `spa_port` (default `UDP 61201`) immediately after Stage 1:

```
+----------------+----------+------------------+-----------------------+
| client_id_len  | client_id| nonce (12 bytes) | AES-256-GCM Ciphertext|
| (1 byte, uint8)| (N bytes)|                  | (+ 16-byte GCM tag)   |
+----------------+----------+------------------+-----------------------+
```

- **Plaintext JSON** (UTF-8, inside AES-256-GCM):
  ```json
  {
    "ts": 1764675000,
    "service": "ssh",
    "action": "open"
  }
  ```
- **AAD (Additional Authenticated Data)**: `client_id` UTF-8 bytes.
- **Verification**:
  1. Source IP must have completed Stage 1 knock within the last `15s`.
  2. `client_id` must exist in the active device vault (not revoked).
  3. AES-256-GCM decryption with `spa_key` and `aad = client_id.encode("utf-8")` must succeed.
  4. `abs(server_now - ts) <= auth_window_seconds` (default `15s`).
  5. `(client_id, nonce)` must not exist in the SQLite WAL replay-protection table `nonces`.
  6. `service` must be defined in `[services.<name>]` in `tenebris.toml`.
- Upon success, the firewall backend adds `src_ip` to the configured set with `ttl_seconds` timeout.
- **Optional Dynamic Port Mode (`dynamic_port = true`)**:
  - Server computes `dyn_port = 10000 + (uint32_be(HMAC-SHA256(dyn_key, struct.pack(">Q", slot) + service)[:4]) % 50000)`.
  - `nftables` adds `{ src_ip . dyn_port timeout <ttl>s }` to a `ipv4_addr . inet_service` set and redirects traffic via `prerouting` DNAT to the internal service port. Client receives `dynamic_port` in `tenebris_knock.py` output.

---

## 5. Client Provisioning Profile (`profile.json`)
```json
{
  "client_id": "laptop_01",
  "server_host": "203.0.113.10",
  "spa_port": 61201,
  "device_secret": "<64-hex>",
  "knock_secret": "<64-hex>"
}
```


## 4. Optional X25519 Forward-Secret Key Ratchet

When `[ratchet] enabled = true` is configured in `tenebris.toml`:
1. Client generates an ephemeral X25519 keypair `(c_priv, c_pub)` and signs `HMAC-SHA256(device_secret, f"{client_id}:{ts}:".encode() + c_pub)`.
2. Client sends `POST /v1/ratchet` with `{client_id, client_pub_b64, ts, proof}` (over TLS when `tls_cert`/`tls_key` are configured, or behind a TLS reverse proxy).
3. Server verifies timestamp window and HMAC proof, generates ephemeral `(s_priv, s_pub)`, computes `shared_dh = X25519(s_priv, c_pub)`, and derives:
   `new_secret = HKDF-SHA256(ikm=shared_dh, salt=current_secret, info=f"tenebris-ratchet-v1:{client_id}:{new_epoch}", len=32)`.
4. Server retains `prev_secret` as a grace fallback until the first valid SPA packet using `new_secret` clears it.
