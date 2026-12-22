# Tenebris (v1.0.0)

[![Tests](https://github.com/rupusrupus/Tenebris/actions/workflows/test.yml/badge.svg)](https://github.com/rupusrupus/Tenebris/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

[日本語](./README.md) | **English**

**Tenebris** is a lightweight, general-purpose stealth authentication gate that keeps your Linux server's ports completely hidden (`Silent DROP`) and opens them only to source IPs that pass **2-stage stealth authentication** for a configured TTL.

- **To attackers**: SSH, VPN, admin panels, and all protected ports appear completely unresponsive (`Silent DROP`).
- **To authorized users**: Run the CLI or embed one of the **6-language SDKs** in just a few lines to authenticate and connect automatically.

---

## How It Works (2-Stage Stealth Authentication)

```mermaid
sequenceDiagram
    participant C as Client (client/ CLI & SDK)
    participant FW as Firewall (nftables / ipset)
    participant D as tenebrisd (server/ daemon)
    Note over FW: Default: all protected ports DROP
    C->>FW: 1. UDP knock on 4 ports rotating every 30s slot
    FW-->>D: Passively sniffed (no response sent)
    C->>FW: 2. Per-device AES-256-GCM encrypted SPA packet
    FW-->>D: Verified & replay-checked
    D->>FW: Allow src IP (+ optional dynamic port) for TTL seconds
    C->>FW: 3. Connect to SSH / VPN / Admin panel
```

---

## Repository Structure

| Path | Role |
|---|---|
| **[`server/`](./server/README.md)** | **Server suite** (`install.sh`, `config/`, `systemd/`, `src/` daemon & `tenebris` CLI) |
| **[`client/`](./client/README.md)** | **Client suite** (`cli/` standalone tool, `windows/` tray & launcher, `sdk/` 6-language SDKs) |
| **`docs/`** | **[Pros, Cons & Use Cases](./docs/PROS_CONS_AND_USE_CASES.md)** / **[Protocol Specification](./docs/SPEC.md)** |
| **`tests/`** | **Unit tests (`test_tenebris.py`)** & **cross-language reference vectors (`vectors.json`)** |

---

## Quick Start

### 1. Server Setup (`server/`)

```bash
# Install (pass --apply-nftables to also load the nftables template)
sudo bash server/install.sh

# Initialize server keys & issue a client profile.json
sudo tenebris init
sudo tenebris device add laptop_01 --out /tmp/laptop_01.json
```

> [!WARNING]
> **Lockout prevention**: `server/config/nftables-tenebris.nft` sets the `input` chain policy to `drop`. Before running `sudo bash server/install.sh --apply-nftables`, make sure you have an out-of-band emergency access method (such as your cloud/VPS serial or web console). Consider testing first with `backend = "dry_run"` in `/etc/tenebris/tenebris.toml`.

### 2. Client Connection (`client/`)

```bash
# Open a protected port via the standalone CLI
python3 client/cli/tenebris_knock.py --profile /tmp/laptop_01.json --service ssh
```

See **[`client/README.md`](./client/README.md)** for embedding examples in Python, Node.js/TS, Go, C#/.NET, Java, and Kotlin.

---

## Optional: X25519 Key Ratchet (`[ratchet]`)

Setting `[ratchet] enabled = true` in `tenebris.toml` enables an optional forward-secret key rotation HTTP/HTTPS endpoint (`POST /v1/ratchet`, disabled by default, bound to `127.0.0.1:61202`).
- Server: Configure the `[ratchet]` section in `tenebris.example.toml` (`listen_host`, `listen_port`, `tls_cert`, `tls_key`) and manage via `tenebris device ratchet`.
- Client: Use `tenebris_knock.py --ratchet` / `--ratchet-url` or `TenebrisClient.ratchet()` in the Python SDK (the previous key stays accepted for a single grace window until the new key succeeds once).

---

## Security, Changelog & License

- **Security Policy**: [`SECURITY.md`](./SECURITY.md)
- **Changelog**: [`CHANGELOG.md`](./CHANGELOG.md)
- **License**: [MIT License](./LICENSE)
