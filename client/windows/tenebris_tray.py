#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tenebris Windows System Tray Indicator (Zero-Dependency Win32 ctypes).

Features:
- Lightweight Windows system-tray indicator using standard library + Win32 ctypes
- Toggleable Auto-Auth (startup / network change / sleep resume)
- Toggleable Auto-Repair (retry backoff on failure)
- Manual "Send Knock+SPA Now" action
- Uses standard Tenebris profile.json (no Noctra-specific dependencies)
"""

import argparse
import ctypes
from ctypes import wintypes
import datetime
import json
import os
import socket
import struct
import sys
import threading
import time
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CLI_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "cli"))
if CLI_DIR not in sys.path:
    sys.path.insert(0, CLI_DIR)

from tenebris_knock import send_knock_and_spa  # noqa: E402

LOG_PATH = os.path.join(SCRIPT_DIR, "tenebris_tray.log")
SETTINGS_PATH = os.path.join(SCRIPT_DIR, "tray_settings.json")
DEFAULT_SETTINGS = {"auto_auth": True, "auto_repair": True}


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 512 * 1024:
            with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
                tail = f.readlines()[-500:]
            with open(LOG_PATH, "w", encoding="utf-8") as f:
                f.writelines(tail)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {msg}\n")
    except Exception:
        pass


def load_settings(path: str = SETTINGS_PATH) -> dict:
    cfg = dict(DEFAULT_SETTINGS)
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                cfg["auto_auth"] = bool(raw.get("auto_auth", True))
                cfg["auto_repair"] = bool(raw.get("auto_repair", True))
    except Exception:
        pass
    return cfg


def save_settings(cfg: dict, path: str = SETTINGS_PATH) -> None:
    clean = {
        "auto_auth": bool(cfg.get("auto_auth", True)),
        "auto_repair": bool(cfg.get("auto_repair", True)),
    }
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(clean, f, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass


def _get_net_fingerprint(host: str, port: int) -> tuple[str, tuple[str, ...]]:
    outbound = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, port))
            outbound = s.getsockname()[0]
    except Exception:
        pass
    locals_set: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                locals_set.add(ip)
    except Exception:
        pass
    return (outbound, tuple(sorted(locals_set)))


class TrayController:
    def __init__(self, prof: dict, service: str, settings_path: str = SETTINGS_PATH):
        self.prof = prof
        self.host = str(prof.get("host") or prof.get("server_host") or "")
        self.cid = str(prof.get("client_id") or "")
        self.dev_sec = str(prof.get("device_secret") or "")
        self.k_sec = str(prof.get("knock_secret") or "")
        self.spa_port = int(prof.get("spa_port") or 61201)
        self.service = service or str(prof.get("service") or "ssh")
        self.settings_path = settings_path

        self.lock = threading.Lock()
        self.settings = load_settings(self.settings_path)
        self.last_auth_time = "Not sent"
        self.last_auth_ok: bool | None = None
        self.stop_event = threading.Event()
        self.manual_event = threading.Event()

    def get_settings(self) -> dict:
        with self.lock:
            return dict(self.settings)

    def toggle_setting(self, key: str) -> bool:
        with self.lock:
            new_val = not bool(self.settings.get(key, True))
            self.settings[key] = new_val
            save_settings(self.settings, self.settings_path)
        log(f"Setting updated: {key} = {new_val}")
        return new_val

    def trigger_manual_auth(self) -> None:
        self.manual_event.set()

    def send_once(self, reason: str) -> bool:
        try:
            res = send_knock_and_spa(
                host=self.host,
                client_id=self.cid,
                device_secret_hex=self.dev_sec,
                knock_secret_hex=self.k_sec,
                service=self.service,
                spa_port=self.spa_port,
            )
            log(f"Tenebris OK ({reason}) -> {self.host}:{self.spa_port} service={self.service} dyn_port={res.get('dynamic_port')}")
            with self.lock:
                self.last_auth_ok = True
                self.last_auth_time = datetime.datetime.now().strftime("%H:%M:%S")
            return True
        except Exception as e:
            log(f"[WARN] Tenebris failed ({reason}): {e}")
            with self.lock:
                self.last_auth_ok = False
                self.last_auth_time = datetime.datetime.now().strftime("%H:%M:%S")
            return False

    def run_worker(self) -> None:
        log(
            f"TenebrisTray started for client_id={self.cid} host={self.host} service={self.service} "
            f"(auto_auth={self.settings['auto_auth']}, auto_repair={self.settings['auto_repair']})"
        )
        pending_reason: str | None = None
        fail_count = 0

        if self.get_settings()["auto_auth"]:
            if not self.send_once("startup"):
                if self.get_settings()["auto_repair"]:
                    pending_reason = "startup_retry"
                    fail_count = 1

        last_fp = _get_net_fingerprint(self.host, self.spa_port)
        last_wall = time.time()
        last_attempt_ts = last_wall

        while not self.stop_event.is_set():
            if self.manual_event.wait(timeout=15):
                self.manual_event.clear()
                if self.stop_event.is_set():
                    break
                last_attempt_ts = time.time()
                if self.send_once("manual"):
                    pending_reason = None
                    fail_count = 0
                elif self.get_settings()["auto_repair"]:
                    pending_reason = "manual_retry"
                    fail_count = 1
                continue

            if self.stop_event.is_set():
                break

            cfg = self.get_settings()
            now_wall = time.time()
            sleep_resume = (now_wall - last_wall) > 60
            last_wall = now_wall
            cur_fp = _get_net_fingerprint(self.host, self.spa_port)
            net_changed = (cur_fp != last_fp) and bool(cur_fp[0] or cur_fp[1])
            if net_changed:
                last_fp = cur_fp

            if sleep_resume and cfg["auto_auth"]:
                pending_reason = "sleep_resume"
                fail_count = 0
            elif net_changed and cfg["auto_auth"]:
                pending_reason = "network_change"
                fail_count = 0

            if pending_reason is not None and not cfg["auto_auth"] and not cfg["auto_repair"]:
                pending_reason = None
                fail_count = 0

            retry_wait = min(60, 15 * (fail_count + 1)) if fail_count > 0 else 10
            if pending_reason is not None and (now_wall - last_attempt_ts) >= retry_wait:
                last_attempt_ts = now_wall
                if self.send_once(pending_reason):
                    pending_reason = None
                    fail_count = 0
                elif cfg["auto_repair"]:
                    fail_count += 1
                else:
                    pending_reason = None
                    fail_count = 0


WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_COMMAND = 0x0111
WM_DESTROY = 0x0002
WM_TIMER = 0x0113
WM_RBUTTONUP = 0x0205
WM_LBUTTONUP = 0x0202

NIF_MESSAGE = 0x01
NIF_ICON = 0x02
NIF_TIP = 0x04
NIF_GUID = 0x00000020
NIM_ADD = 0x00
NIM_MODIFY = 0x01
NIM_DELETE = 0x02

MF_STRING = 0x0000
MF_SEPARATOR = 0x0800
MF_CHECKED = 0x0008
MF_UNCHECKED = 0x0000
MF_GRAYED = 0x0001
TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RIGHTBUTTON = 0x0002
IDI_APPLICATION = 32512
IDI_SHIELD = 32518

TIMER_HEALTH_ID = 1
TIMER_HEALTH_MS = 30000
TRAY_GUID_STR = "9b5f3d2c-8a4e-4c0b-ad6f-2e3a4b5c6d7e"

ID_MANUAL_AUTH = 2001
ID_TOGGLE_AUTO_AUTH = 2002
ID_TOGGLE_AUTO_REPAIR = 2003
ID_OPEN_LOG = 2004
ID_EXIT = 2005

LRESULT = getattr(wintypes, "LRESULT", ctypes.c_ssize_t)
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _make_guid(guid_str: str) -> GUID:
    u = uuid.UUID(guid_str)
    b = u.bytes_le
    d1, d2, d3 = struct.unpack("<IHH", b[:8])
    d4 = (ctypes.c_ubyte * 8)(*b[8:])
    return GUID(d1, d2, d3, d4)


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", wintypes.HICON),
    ]


class Win32TrayIndicator:
    def __init__(self, ctrl: TrayController):
        self.ctrl = ctrl
        self.user32 = ctypes.windll.user32
        self.shell32 = ctypes.windll.shell32
        self.kernel32 = ctypes.windll.kernel32
        self.hwnd = None
        self._hicon = None
        self._hicon_owned = False
        self._guid = _make_guid(TRAY_GUID_STR)
        self._use_guid = True
        self._wndproc_ref = WNDPROC(self._wnd_proc)
        self._configure_win32_types()
        self.msg_taskbar_created = self.user32.RegisterWindowMessageW("TaskbarCreated")

    def _configure_win32_types(self):
        u = self.user32
        s = self.shell32
        k = self.kernel32
        k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        k.GetModuleHandleW.restype = wintypes.HMODULE
        u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u.DefWindowProcW.restype = LRESULT
        u.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
        u.LoadIconW.restype = wintypes.HICON
        u.CreateIconFromResourceEx.argtypes = [
            ctypes.c_char_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, wintypes.UINT,
        ]
        u.CreateIconFromResourceEx.restype = wintypes.HICON
        u.DestroyIcon.argtypes = [wintypes.HICON]
        u.DestroyIcon.restype = wintypes.BOOL
        u.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        u.RegisterWindowMessageW.restype = wintypes.UINT
        u.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, wintypes.LPVOID]
        u.SetTimer.restype = ctypes.c_size_t
        u.KillTimer.argtypes = [wintypes.HWND, ctypes.c_size_t]
        u.KillTimer.restype = wintypes.BOOL
        u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        u.RegisterClassW.restype = wintypes.ATOM
        u.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
        ]
        u.CreateWindowExW.restype = wintypes.HWND
        u.DestroyWindow.argtypes = [wintypes.HWND]
        u.DestroyWindow.restype = wintypes.BOOL
        u.CreatePopupMenu.argtypes = []
        u.CreatePopupMenu.restype = wintypes.HMENU
        u.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        u.AppendMenuW.restype = wintypes.BOOL
        u.TrackPopupMenu.argtypes = [
            wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, wintypes.HWND, wintypes.LPVOID,
        ]
        u.TrackPopupMenu.restype = wintypes.BOOL
        u.DestroyMenu.argtypes = [wintypes.HMENU]
        u.DestroyMenu.restype = wintypes.BOOL
        u.SetForegroundWindow.argtypes = [wintypes.HWND]
        u.SetForegroundWindow.restype = wintypes.BOOL
        u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u.PostMessageW.restype = wintypes.BOOL
        u.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        u.GetCursorPos.restype = wintypes.BOOL
        u.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        u.GetMessageW.restype = wintypes.BOOL
        u.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u.TranslateMessage.restype = wintypes.BOOL
        u.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u.DispatchMessageW.restype = LRESULT
        u.PostQuitMessage.argtypes = [ctypes.c_int]
        u.PostQuitMessage.restype = None
        s.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
        s.Shell_NotifyIconW.restype = wintypes.BOOL

    def _tip_text(self) -> str:
        cfg = self.ctrl.get_settings()
        a = "ON" if cfg["auto_auth"] else "OFF"
        r = "ON" if cfg["auto_repair"] else "OFF"
        return f"Tenebris ({self.ctrl.service}) AutoAuth:{a} AutoRepair:{r}"[:127]

    def _show_menu(self):
        cfg = self.ctrl.get_settings()
        with self.ctrl.lock:
            last_t = self.ctrl.last_auth_time
            last_ok = self.ctrl.last_auth_ok
        st_str = "OK" if last_ok is True else ("ERR" if last_ok is False else "IDLE")

        menu = self.user32.CreatePopupMenu()
        self.user32.AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, f"Tenebris ({self.ctrl.cid}) — {last_t} [{st_str}]")
        self.user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        self.user32.AppendMenuW(menu, MF_STRING, ID_MANUAL_AUTH, f"Send Knock+SPA Now ({self.ctrl.service})")
        self.user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        self.user32.AppendMenuW(
            menu,
            MF_STRING | (MF_CHECKED if cfg["auto_auth"] else MF_UNCHECKED),
            ID_TOGGLE_AUTO_AUTH,
            "Auto-Auth (Startup / Network / Sleep)",
        )
        self.user32.AppendMenuW(
            menu,
            MF_STRING | (MF_CHECKED if cfg["auto_repair"] else MF_UNCHECKED),
            ID_TOGGLE_AUTO_REPAIR,
            "Auto-Repair (Retry on Failure)",
        )
        self.user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        self.user32.AppendMenuW(menu, MF_STRING, ID_OPEN_LOG, "Open Log")
        self.user32.AppendMenuW(menu, MF_STRING, ID_EXIT, "Exit")

        pt = wintypes.POINT()
        self.user32.GetCursorPos(ctypes.byref(pt))
        self.user32.SetForegroundWindow(self.hwnd)
        self.user32.TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, self.hwnd, None)
        self.user32.PostMessageW(self.hwnd, 0, 0, 0)
        self.user32.DestroyMenu(menu)

    def _create_tray_icon(self) -> tuple[int, bool]:
        """Build a 16x16 32-bit BGRA badge icon with a stylized 'T' in pure Python."""
        w, h = 16, 16
        header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
        bg = (45, 52, 22, 255)
        border = (130, 215, 70, 255)
        fg = (255, 255, 255, 255)
        trans = (0, 0, 0, 0)
        rows = []
        for y in range(h - 1, -1, -1):
            for x in range(w):
                if x < 1 or x > 14 or y < 1 or y > 14 or (x in (1, 14) and y in (1, 14)):
                    px = trans
                elif x in (1, 14) or y in (1, 14) or (x in (2, 13) and y in (2, 13)):
                    px = border
                elif (y in (4, 5) and 4 <= x <= 11) or (x in (7, 8) and 4 <= y <= 11):
                    px = fg
                else:
                    px = bg
                rows.append(struct.pack("<BBBB", *px))
        dib = header + b"".join(rows) + (b"\x00" * (h * 4))
        hicon = self.user32.CreateIconFromResourceEx(dib, len(dib), True, 0x00030000, w, h, 0)
        if hicon:
            return hicon, True
        fallback = self.user32.LoadIconW(None, ctypes.cast(IDI_SHIELD, wintypes.LPCWSTR))
        if not fallback:
            fallback = self.user32.LoadIconW(None, ctypes.cast(IDI_APPLICATION, wintypes.LPCWSTR))
        return fallback, False

    def _build_nid(self, flags: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = flags | (NIF_GUID if self._use_guid else 0)
        if self._use_guid:
            nid.guidItem = self._guid
        return nid

    def _add_icon(self) -> bool:
        self.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._build_nid(0)))
        nid = self._build_nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = self._hicon
        nid.szTip = self._tip_text()
        if self.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
            return True
        if self._use_guid:
            self._use_guid = False
            nid = self._build_nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
            nid.uCallbackMessage = WM_TRAYICON
            nid.hIcon = self._hicon
            nid.szTip = self._tip_text()
            return bool(self.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        return False

    def _update_tip(self) -> bool:
        nid = self._build_nid(NIF_TIP)
        nid.szTip = self._tip_text()
        return bool(self.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        if self.msg_taskbar_created and msg == self.msg_taskbar_created:
            log("TaskbarCreated received; re-registering tray icon")
            self._add_icon()
            return 0
        if msg == WM_TIMER and wparam == TIMER_HEALTH_ID:
            if not self._update_tip():
                log("Tray icon missing on health check; re-registering")
                self._add_icon()
            return 0
        if msg == WM_TRAYICON:
            if lparam in (WM_RBUTTONUP, WM_LBUTTONUP):
                self._show_menu()
                return 0
        elif msg == WM_COMMAND:
            cmd_id = wparam & 0xFFFF
            if cmd_id == ID_MANUAL_AUTH:
                self.ctrl.trigger_manual_auth()
            elif cmd_id == ID_TOGGLE_AUTO_AUTH:
                self.ctrl.toggle_setting("auto_auth")
                self._update_tip()
            elif cmd_id == ID_TOGGLE_AUTO_REPAIR:
                self.ctrl.toggle_setting("auto_repair")
                self._update_tip()
            elif cmd_id == ID_OPEN_LOG:
                if os.path.exists(LOG_PATH):
                    os.startfile(LOG_PATH)
            elif cmd_id == ID_EXIT:
                self.ctrl.stop_event.set()
                self.ctrl.manual_event.set()
                self.user32.DestroyWindow(hwnd)
            return 0
        elif msg == WM_DESTROY:
            self.user32.KillTimer(hwnd, TIMER_HEALTH_ID)
            self.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._build_nid(0)))
            if self._hicon_owned and self._hicon:
                self.user32.DestroyIcon(self._hicon)
                self._hicon = None
                self._hicon_owned = False
            self.user32.PostQuitMessage(0)
            return 0
        return self.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def run(self):
        hinst = self.kernel32.GetModuleHandleW(None)
        self._hicon, self._hicon_owned = self._create_tray_icon()
        cls_name = "TenebrisTrayWnd"
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        self.user32.RegisterClassW(ctypes.byref(wc))

        self.hwnd = self.user32.CreateWindowExW(
            0, cls_name, "TenebrisTray", 0, 0, 0, 0, 0, None, None, hinst, None
        )
        if not self.hwnd:
            raise RuntimeError(f"CreateWindowExW failed (err={self.kernel32.GetLastError()})")
        if self._add_icon():
            log(f"Tray icon registered (hwnd={hex(self.hwnd)}, guid={self._use_guid})")
        else:
            log(f"[WARN] Tray icon initial add deferred (err={self.kernel32.GetLastError()}); will retry via TaskbarCreated/timer")
        self.user32.SetTimer(self.hwnd, TIMER_HEALTH_ID, TIMER_HEALTH_MS, None)

        msg = wintypes.MSG()
        while self.user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.user32.TranslateMessage(ctypes.byref(msg))
            self.user32.DispatchMessageW(ctypes.byref(msg))


def main() -> int:
    parser = argparse.ArgumentParser(description="Tenebris Windows Tray Indicator")
    parser.add_argument("--profile", default=os.path.join(SCRIPT_DIR, "profile.json"), help="Path to Tenebris profile.json")
    parser.add_argument("--service", default="", help="Service name (default: profile value or 'ssh')")
    parser.add_argument("--no-tray", action="store_true", help="Run headless without tray icon")
    parser.add_argument("--once", action="store_true", help="Send Knock+SPA once and exit")
    args = parser.parse_args()

    if not os.path.exists(args.profile):
        print(f"Profile not found: {args.profile}", file=sys.stderr)
        return 1
    with open(args.profile, "r", encoding="utf-8") as f:
        prof = json.load(f)

    ctrl = TrayController(prof, args.service)
    if args.once:
        return 0 if ctrl.send_once("once") else 1

    if args.no_tray or os.name != "nt":
        ctrl.run_worker()
        return 0

    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.GetLastError.argtypes = []
    k32.GetLastError.restype = wintypes.DWORD
    k32.ReleaseMutex.argtypes = [wintypes.HANDLE]
    k32.ReleaseMutex.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    mutex = k32.CreateMutexW(None, True, "Local\\TenebrisTrayPy")
    if k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        if mutex:
            k32.CloseHandle(mutex)
        return 0

    worker = threading.Thread(target=ctrl.run_worker, daemon=True)
    worker.start()
    try:
        Win32TrayIndicator(ctrl).run()
    finally:
        ctrl.stop_event.set()
        ctrl.manual_event.set()
        if mutex:
            k32.ReleaseMutex(mutex)
            k32.CloseHandle(mutex)
    return 0


if __name__ == "__main__":
    sys.exit(main())
