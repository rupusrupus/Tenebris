#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tenebris Manual Windows Launcher (GUI + CLI).
For users who do not run a background tray indicator and want to send
Tenebris Knock+SPA packets manually on demand using profile.json.
"""

import argparse
import json
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CLI_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "cli"))
if CLI_DIR not in sys.path:
    sys.path.insert(0, CLI_DIR)

from tenebris_knock import send_knock_and_spa  # noqa: E402


class TenebrisLauncherApp:
    def __init__(self, root: tk.Tk, profile_path: str):
        self.root = root
        self.root.title("Tenebris Manual Launcher")
        self.root.geometry("500x300")
        self.root.resizable(False, False)
        self.root.configure(bg="#0f172a")

        self.var_profile = tk.StringVar(value=profile_path)
        self.var_service = tk.StringVar(value="ssh")
        self.var_status = tk.StringVar(value="Idle (no background process / manual mode)")
        self._build_ui()

    def _build_ui(self):
        main = tk.Frame(self.root, bg="#0f172a", padx=18, pady=16)
        main.pack(fill="both", expand=True)

        tk.Label(
            main, text="Tenebris Manual Knock+SPA", bg="#0f172a", fg="#f8fafc",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w", pady=(0, 10))

        row_p = tk.Frame(main, bg="#0f172a")
        row_p.pack(fill="x", pady=(0, 8))
        row_p.columnconfigure(1, weight=1)
        tk.Label(row_p, text="Profile:", bg="#0f172a", fg="#cbd5e1", width=9, anchor="w").grid(row=0, column=0)
        tk.Entry(row_p, textvariable=self.var_profile, bg="#1e293b", fg="#f1f5f9", relief="flat").grid(
            row=0, column=1, sticky="ew", padx=(0, 6), ipady=3
        )
        tk.Button(
            row_p, text="Browse...", command=self._pick_profile,
            bg="#334155", fg="#f8fafc", relief="flat", padx=8, cursor="hand2",
        ).grid(row=0, column=2)

        row_s = tk.Frame(main, bg="#0f172a")
        row_s.pack(fill="x", pady=(0, 12))
        tk.Label(row_s, text="Service:", bg="#0f172a", fg="#cbd5e1", width=9, anchor="w").pack(side="left")
        tk.Entry(row_s, textvariable=self.var_service, bg="#1e293b", fg="#f1f5f9", relief="flat", width=18).pack(
            side="left", ipady=3
        )

        tk.Label(
            main, textvariable=self.var_status, bg="#1e293b", fg="#e2e8f0",
            padx=10, pady=8, anchor="w", justify="left", wraplength=440,
        ).pack(fill="x", pady=(0, 12))

        self.btn_send = tk.Button(
            main, text="Send Tenebris Knock+SPA", command=self._send_now,
            bg="#2563eb", fg="#ffffff", relief="flat", pady=9, font=("Segoe UI", 10, "bold"), cursor="hand2",
        )
        self.btn_send.pack(fill="x", pady=(0, 8))

        tray_path = os.path.join(SCRIPT_DIR, "tenebris_tray.py")
        if os.path.exists(tray_path):
            tk.Button(
                main, text="Start Tray Indicator", command=self._start_tray,
                bg="#1e293b", fg="#93c5fd", relief="flat", pady=6, cursor="hand2",
            ).pack(fill="x")

    def _pick_profile(self):
        p = filedialog.askopenfilename(filetypes=[("JSON files", "*.json"), ("All files", "*.*")])
        if p:
            self.var_profile.set(p)

    def _send_now(self):
        p = self.var_profile.get().strip()
        svc = self.var_service.get().strip() or "ssh"
        if not os.path.exists(p):
            self.var_status.set(f"Error: profile not found: {p}")
            return
        self.btn_send.config(state="disabled")
        self.var_status.set("Sending Knock+SPA...")

        def _worker():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    prof = json.load(f)
                res = send_knock_and_spa(
                    host=str(prof.get("host") or prof.get("server_host") or ""),
                    client_id=str(prof.get("client_id") or ""),
                    device_secret_hex=str(prof.get("device_secret") or ""),
                    knock_secret_hex=str(prof.get("knock_secret") or ""),
                    service=svc,
                    spa_port=int(prof.get("spa_port") or 61201),
                )
                self.root.after(0, lambda: self.var_status.set(f"OK: {res['host']} service={svc} dyn_port={res['dynamic_port']}"))
            except Exception as e:
                self.root.after(0, lambda err=str(e): self.var_status.set(f"Error: {err}"))
            finally:
                self.root.after(0, lambda: self.btn_send.config(state="normal"))

        threading.Thread(target=_worker, daemon=True).start()

    def _start_tray(self):
        pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if not os.path.exists(pyw):
            pyw = sys.executable
        tray_path = os.path.join(SCRIPT_DIR, "tenebris_tray.py")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            [pyw, tray_path, "--profile", self.var_profile.get().strip(), "--service", self.var_service.get().strip() or "ssh"],
            cwd=SCRIPT_DIR,
            creationflags=flags,
        )
        self.var_status.set("Started tray indicator.")


def main() -> int:
    default_prof = os.path.join(SCRIPT_DIR, "profile.json")
    if not os.path.exists(default_prof):
        default_prof = os.path.abspath(os.path.join(CLI_DIR, "profile.example.json"))

    parser = argparse.ArgumentParser(description="Tenebris Manual Windows Launcher")
    parser.add_argument("--profile", default=default_prof, help="Path to profile.json")
    parser.add_argument("--service", default="ssh", help="Service name")
    parser.add_argument("--auth", action="store_true", help="Send Knock+SPA once via CLI and exit")
    args = parser.parse_args()

    if args.auth:
        with open(args.profile, "r", encoding="utf-8") as f:
            prof = json.load(f)
        res = send_knock_and_spa(
            host=str(prof.get("host") or prof.get("server_host") or ""),
            client_id=str(prof.get("client_id") or ""),
            device_secret_hex=str(prof.get("device_secret") or ""),
            knock_secret_hex=str(prof.get("knock_secret") or ""),
            service=args.service,
            spa_port=int(prof.get("spa_port") or 61201),
        )
        print(json.dumps(res, indent=2))
        return 0

    root = tk.Tk()
    TenebrisLauncherApp(root, args.profile)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
