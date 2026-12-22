# Tenebris (v1.0.0)

[![Tests](https://github.com/rupusrupus/Tenebris/actions/workflows/test.yml/badge.svg)](https://github.com/rupusrupus/Tenebris/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**日本語** | [English](./README.en.md)

**Tenebris** は、Linux サーバーの公開ポートを完全に隠したまま、**「2段階ステルス認証」を通過した端末の IP だけに指定秒数だけ扉を開く** 軽量・汎用セキュリティゲートです。

- **攻撃者から見ると**: SSH / VPN / 管理画面など **全ポートが応答ゼロ（Silent DROP）** に見えます。
- **正規ユーザーから見ると**: CLI または各言語の **SDK を数行組み込むだけ** で、自動認証して即接続できます。

---

## 仕組み（2段階ステルス認証の流れ）

```mermaid
sequenceDiagram
    participant C as クライアント (client/ CLI・SDK)
    participant FW as サーバー FW (nftables / ipset)
    participant D as tenebrisd (server/ 監視)
    Note over FW: 初期状態: 全保護ポート DROP
    C->>FW: 1. 30秒スロットで変わる4ポートへ UDP ノック
    FW-->>D: パケットを傍受（応答は返さない）
    C->>FW: 2. 端末別 AES-256-GCM 暗号化 SPA パケット
    FW-->>D: 検証・リプレイ確認 OK
    D->>FW: 送信元 IP (+任意で動的ポート) を TTL 秒だけ登録
    C->>FW: 3. SSH / VPN / 管理画面へ接続成功
```

---

## リポジトリ構成（サーバー側・クライアント側を明確に分離）

| パス | 役割 |
|---|---|
| **[`server/`](./server/README.md)** | **サーバー側一式**（`install.sh`, `config/`, `systemd/`, `src/` デーモン＆`tenebris`） |
| **[`client/`](./client/README.md)** | **クライアント側一式**（`cli/` 単体コマンド ＋ `sdk/` 6言語組み込みモジュール） |
| **`docs/`** | **[メリット・デメリット・有効シーン](./docs/PROS_CONS_AND_USE_CASES.md)** ／ **[プロトコル仕様書](./docs/SPEC.md)** |
| **`tests/`** | **単体テスト (`test_tenebris.py`)** ＆ **全言語共通検証ベクタ (`vectors.json`)** |

---

## クイックスタート

### 1. サーバー側導入 (`server/`)
```bash
# インストール（nftables テンプレートも適用する場合は --apply-nftables）
sudo bash server/install.sh

# 秘密鍵初期化 & クライアント用 profile.json 発行
sudo tenebris init
sudo tenebris device add laptop_01 --out /tmp/laptop_01.json
```

> [!WARNING]
> **ロックアウト防止**: `server/config/nftables-tenebris.nft` は `input` チェーンのデフォルトポリシーを `drop` に設定します。`--apply-nftables` を実行する前に、**必ずクラウドコンソール / VPS の VNC 等の緊急接続手段を確保**してください。本番適用の前に、`/etc/tenebris/tenebris.toml` で `backend = "dry_run"` を指定して動作確認することを推奨します。

### 2. クライアント側からの接続 (`client/`)
```bash
# CLI 単体でポート開放
python3 client/cli/tenebris_knock.py --profile /tmp/laptop_01.json --service ssh
```

各言語アプリへの組み込み例（Python / Node.js・TS / Go / C# / Java / Kotlin）は **[`client/README.md`](./client/README.md)** を参照してください。


## オプション機能: X25519 鍵ラチェット (`[ratchet]`)

`tenebris.toml` で `[ratchet] enabled = true` を設定すると、端末固有シークレットを前方秘匿性付きで前進更新できる HTTP/HTTPS エンドポイント（`POST /v1/ratchet`）が有効になります（デフォルトは無効）。
- サーバー側: `tenebris.example.toml` の `[ratchet]` セクション（`listen_host`, `listen_port`, `tls_cert`, `tls_key`）および `tenebris device ratchet` CLI
- クライアント側: `tenebris_knock.py --ratchet` / `--ratchet-url` または Python SDK `TenebrisClient.ratchet()`（旧鍵は新鍵による初回 SPA 成功まで 1 回分の猶予保持）

---

## セキュリティ・変更履歴・ライセンス

- **セキュリティポリシー**: [`SECURITY.md`](./SECURITY.md)
- **変更履歴**: [`CHANGELOG.md`](./CHANGELOG.md)
- **ライセンス**: [MIT License](./LICENSE)
