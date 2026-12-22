# Tenebris Client (`client/`)

**この `client/` フォルダだけで完結** しており、CLI 単体実行と 6 言語の組み込み SDK を含みます。

## 構成
- `cli/`: 単体 CLI ツール（`tenebris_knock.py`）とプロファイル雛形（`profile.example.json`）
- `windows/`: Windows 用タスクトレイ インジケーター（`tenebris_tray.py`）＆手動ランチャー（`tenebris_launcher.py`）
- `sdk/`: アプリ組み込み用モジュール（`python` / `node` / `go` / `dotnet` / `java` / `kotlin`）

---

## 1. CLI から今すぐ試す (`cli/`)
```bash
python3 cli/tenebris_knock.py --profile profile.json --service ssh
```

---

## 2. 各プログラム言語へ組み込む (`sdk/`)
どの言語でも **`profile.json` を読み込んで `open("ssh")` を呼ぶだけ** です（検証ベクタ: `../tests/vectors.json`）。

- **Python** (`pip install ./sdk/python`):
  ```python
  from tenebris import TenebrisClient
  res = TenebrisClient.from_profile("profile.json").open("ssh")
  ```
- **Node.js / TypeScript** (`sdk/node/`, 依存ゼロ):
  ```js
  import { TenebrisClient } from "./sdk/node/index.mjs";
  const res = await TenebrisClient.fromProfile("profile.json").open("ssh");
  ```
- **Go** (`sdk/go/`, 標準ライブラリのみ):
  ```go
  c, _ := tenebris.LoadProfile("profile.json")
  res, _ := c.Open("ssh", false)
  ```
- **C# / .NET 8** (`sdk/dotnet/`, 標準ライブラリのみ):
  ```csharp
  using Tenebris.Auth;
  var res = TenebrisClient.FromProfile("profile.json").Open("ssh");
  ```
- **Java 17+** (`sdk/java/`, 単一ファイル・依存ゼロ):
  ```java
  var res = TenebrisClient.fromProfile(Path.of("profile.json")).open("ssh", false);
  ```
- **Kotlin / Android** (`sdk/kotlin/`, 単一ファイル・Coroutine 対応):
  ```kotlin
  val res = TenebrisClient.fromProfile("profile.json").open("ssh")
  ```
