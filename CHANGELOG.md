# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-22

### Added
- **2-Stage Stealth Authentication Server (`server/`)**
  - `tenebrisd.py`: Passive TOTP port-knocking listener and AEAD SPA verification daemon with replay protection (`replay.db`).
  - `tenebris`: CLI utility for initialization (`init`) and device lifecycle management (`device add`, `list`, `revoke`, `ratchet`).
  - `tenebris_vault.py`: Encrypted per-device secret storage (`0600` key permissions).
  - `tenebris_fw.py`: Firewall backends supporting `nftables`, `iptables`, and `dry_run`, with optional dynamic port DNAT binding.
  - Optional X25519 forward-secret key ratchet HTTP/HTTPS endpoint (`[ratchet]`, disabled by default).
  - `install.sh`, `systemd/tenebrisd.service`, `config/tenebris.example.toml`, and `config/nftables-tenebris.nft`.
- **Client CLI & Windows Tools (`client/`)**
  - `client/cli/tenebris_knock.py` and `profile.example.json`.
  - `client/windows/tenebris_tray.py` and `tenebris_launcher.py`.
- **Multi-Language SDKs (`client/sdk/`)**
  - Python, Node.js / TypeScript (zero-dependency), Go (stdlib only), C# / .NET 8, Java 17+, and Kotlin / Android.
- **Documentation & Tests**
  - Protocol specification (`docs/SPEC.md`) and design overview (`docs/PROS_CONS_AND_USE_CASES.md`).
  - Unit tests (`tests/test_tenebris.py`) and cross-language reference vectors (`tests/vectors.json`).
  - GitHub Actions CI (`.github/workflows/test.yml`), `SECURITY.md`, English README (`README.en.md`), and Issue/PR templates.

### Changed
- Set public default SPA UDP port to `61201` and default ratchet port to `61202` (outside the Linux ephemeral range `32768–60999`).
- Updated Go SDK module path to `github.com/rupusrupus/Tenebris/client/sdk/go`.
