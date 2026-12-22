# Tenebris Server (`server/`)

Linux サーバー側に導入する認証デーモン・暗号化鍵保管庫・管理 CLI 一式です。

## 構成
- `install.sh`: `/opt/tenebris/`, `/etc/tenebris/tenebris.toml`, `/usr/local/bin/tenebris`, `tenebrisd.service` を導入
- `config/tenebris.example.toml`: デーモン設定テンプレート（サービス別 TTL・`dynamic_port`・FW バックエンド設定）
- `config/nftables-tenebris.nft`: `nftables` テンプレート（通常ポート＋動的ポート DNAT 対応）
- `systemd/tenebrisd.service`: `systemd` サービス定義
- `src/`: デーモン本体 (`tenebrisd.py`)、暗号コア (`tenebris_crypto.py`)、FW アダプタ (`tenebris_fw.py`)、端末鍵保管庫 (`tenebris_vault.py`)、CLI (`tenebris`)

## 導入とよく使うコマンド
```bash
sudo bash install.sh                     # インストール（--apply-nftables で FW テンプレートも適用）
sudo tenebris init                   # 鍵・SQLite DB 初期化
sudo tenebris device add pc_01 --out /tmp/pc_01.json
sudo tenebris device list            # 登録端末一覧
sudo tenebris device rotate pc_01    # 鍵ローテーション
sudo tenebris device revoke pc_01    # 即時失効
```

### Dry-Run（ファイアウォールを変更しない安全テスト）
```bash
sudo python3 /opt/tenebris/tenebrisd.py --config /etc/tenebris/tenebris.toml --dry-run --udp-only
```
