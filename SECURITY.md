# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in **Tenebris**, please **do not** open a public GitHub Issue.

Instead, report it privately via GitHub Security Advisories:

1. Go to the **Security** tab of this repository (`https://github.com/rupusrupus/Tenebris/security/advisories`).
2. Click **Report a vulnerability**.
3. Include as much detail as possible:
   - Affected component and version (e.g., `server/src/tenebrisd.py`, SDK language, `v1.0.0`)
   - Steps to reproduce or a minimal proof of concept
   - Expected vs. actual behavior and potential security impact
   - Environment details (OS, kernel, Python version, `nftables`/`iptables`)

### Response Expectations

- **Acknowledgement**: Best-effort within 7 days.
- **Triage & Fix**: Critical authentication or firewall-bypass issues are prioritized.
- **Disclosure**: Please allow time for a fix and release before public disclosure.

## Operational Security Notes

- **Time synchronization (NTP)**: Stage 1 TOTP port knocking and Stage 2 SPA timestamp checks require accurate clocks on both server and client. Ensure NTP (e.g., `chrony` or `systemd-timesyncd`) is enabled.
- **Key management**: Keep `/etc/tenebris/*.key`, `/var/lib/tenebris/`, and client `profile.json` files protected with strict permissions (`0600` for secret files). Never commit generated profiles or keys to version control.
- **Firewall lockout prevention**: `server/config/nftables-tenebris.nft` sets `input` chain policy to `drop`. Before running `install.sh --apply-nftables`, always verify that you have out-of-band console access (e.g., VPS/cloud serial or web console), and consider validating first with `backend = "dry_run"`.
- **Optional X25519 ratchet endpoint**: `[ratchet]` is disabled by default and binds to `127.0.0.1:61202`. If exposing it beyond localhost, always configure TLS (`tls_cert` / `tls_key`) or place it behind a TLS-terminating reverse proxy.
