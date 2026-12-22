#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/tenebris"
CONF_DIR="/etc/tenebris"
VAR_DIR="/var/lib/tenebris"
APPLY_NFT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --apply-nftables) APPLY_NFT=1; shift ;;
    -h|--help)
      echo "Usage: sudo bash install.sh [--apply-nftables]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

echo "=== Installing Tenebris Stealth Auth Gate ==="
sudo mkdir -p "$APP_DIR" "$CONF_DIR" "$VAR_DIR"
sudo chmod 750 "$CONF_DIR" "$VAR_DIR"

for f in tenebris_crypto.py tenebris_fw.py tenebris_vault.py tenebrisd.py; do
  sudo install -m 755 -o root -g root "${SCRIPT_DIR}/src/${f}" "${APP_DIR}/${f}"
done
sudo install -m 755 -o root -g root "${SCRIPT_DIR}/src/tenebris" /usr/local/bin/tenebris

if [ ! -f "${CONF_DIR}/tenebris.toml" ]; then
  sudo install -m 640 -o root -g root "${SCRIPT_DIR}/config/tenebris.example.toml" "${CONF_DIR}/tenebris.toml"
  echo "[OK] Created default config at ${CONF_DIR}/tenebris.toml"
else
  echo "[KEEP] Existing ${CONF_DIR}/tenebris.toml preserved"
fi

sudo install -m 644 -o root -g root "${SCRIPT_DIR}/config/nftables-tenebris.nft" "${CONF_DIR}/nftables-tenebris.nft"
sudo install -m 644 -o root -g root "${SCRIPT_DIR}/systemd/tenebrisd.service" /etc/systemd/system/tenebrisd.service
sudo systemctl daemon-reload
sudo systemctl enable tenebrisd.service

if [ "$APPLY_NFT" -eq 1 ]; then
  if command -v nft >/dev/null 2>&1; then
    sudo nft -f "${CONF_DIR}/nftables-tenebris.nft"
    echo "[OK] Applied ${CONF_DIR}/nftables-tenebris.nft"
  else
    echo "[WARN] nft command not found; skipped --apply-nftables" >&2
  fi
fi

echo ""
echo "Next steps:"
echo "  1. sudo tenebris init"
echo "  2. Edit ${CONF_DIR}/tenebris.toml (set listen_interface & services)"
echo "  3. sudo systemctl restart tenebrisd.service"
echo "  4. sudo tenebris device add my_laptop --out /tmp/my_laptop.json"
