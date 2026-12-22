# Tenebris Windows Client (`client/windows/`)

Windows 向けに **トレイ インジケーター** と **手動ランチャー** の 2 通りを提供します（Python 標準ライブラリ + Win32 `ctypes` / `tkinter` 製）。

## 1. タスクトレイ インジケーター (`tenebris_tray.py`)
```powershell
pythonw tenebris_tray.py --profile ..\cli\profile.json --service ssh
```
トレイアイコンの右クリックメニューから以下を切り替えられます：
- **Send Knock+SPA Now**: 今すぐ手動で Knock+SPA を送信
- **Auto-Auth (Startup / Network / Sleep)**: 起動時・回線切替・スリープ復帰時の自動送信 ON/OFF
- **Auto-Repair (Retry on Failure)**: 送信失敗時の自動リトライ ON/OFF

設定は同フォルダの `tray_settings.json` に保存されます。

## 2. 手動ランチャー (`tenebris_launcher.py`)
常駐プロセスや自動認証を使いたくない場合はこちらを使用します：
```powershell
pythonw tenebris_launcher.py
# CLI で 1 回送信する場合:
python tenebris_launcher.py --profile ..\cli\profile.json --service ssh --auth
```
