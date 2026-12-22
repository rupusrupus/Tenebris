#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pluggable firewall backends for Tenebris (nftables, iptables+ipset, dry_run).
All IP addresses and set names are strictly validated before subprocess execution.
"""

import ipaddress
import re
import subprocess
from abc import ABC, abstractmethod

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def validate_ip(ip_str: str) -> str:
    """Validate and normalize an IPv4/IPv6 address string."""
    return str(ipaddress.ip_address(ip_str.strip()))


def validate_ident(name: str, label: str = "identifier") -> str:
    if not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe {label}: {name!r}")
    return name


class FirewallBackend(ABC):
    @abstractmethod
    def allow_ip(self, set_name: str, ip_str: str, ttl_seconds: int, dyn_port: int | None = None) -> list[str]:
        """Allow ip_str (optionally paired with dyn_port) in set_name for ttl_seconds."""


def _validate_port(dyn_port: int | None) -> int | None:
    if dyn_port is None:
        return None
    p = int(dyn_port)
    if not (1 <= p <= 65535):
        raise ValueError(f"Invalid port: {dyn_port}")
    return p


class NftablesBackend(FirewallBackend):
    def __init__(self, table_family: str = "inet", table_name: str = "tenebris"):
        self.table_family = validate_ident(table_family, "table_family")
        self.table_name = validate_ident(table_name, "table_name")

    def allow_ip(self, set_name: str, ip_str: str, ttl_seconds: int, dyn_port: int | None = None) -> list[str]:
        ip_norm = validate_ip(ip_str)
        sname = validate_ident(set_name, "set_name")
        ttl = max(1, int(ttl_seconds))
        port = _validate_port(dyn_port)
        elem = f"{{ {ip_norm} . {port} timeout {ttl}s }}" if port is not None else f"{{ {ip_norm} timeout {ttl}s }}"
        cmd = [
            "nft",
            "add",
            "element",
            self.table_family,
            self.table_name,
            sname,
            elem,
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return cmd


class IptablesIpsetBackend(FirewallBackend):
    def allow_ip(self, set_name: str, ip_str: str, ttl_seconds: int, dyn_port: int | None = None) -> list[str]:
        ip_norm = validate_ip(ip_str)
        sname = validate_ident(set_name, "set_name")
        ttl = max(1, int(ttl_seconds))
        port = _validate_port(dyn_port)
        entry = f"{ip_norm},tcp:{port}" if port is not None else ip_norm
        cmd = ["ipset", "add", sname, entry, "timeout", str(ttl), "-exist"]
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return cmd


class DryRunBackend(FirewallBackend):
    def __init__(self, table_family: str = "inet", table_name: str = "tenebris"):
        self.table_family = validate_ident(table_family, "table_family")
        self.table_name = validate_ident(table_name, "table_name")
        self.recorded: list[list[str]] = []

    def allow_ip(self, set_name: str, ip_str: str, ttl_seconds: int, dyn_port: int | None = None) -> list[str]:
        ip_norm = validate_ip(ip_str)
        sname = validate_ident(set_name, "set_name")
        ttl = max(1, int(ttl_seconds))
        port = _validate_port(dyn_port)
        elem = f"{{ {ip_norm} . {port} timeout {ttl}s }}" if port is not None else f"{{ {ip_norm} timeout {ttl}s }}"
        cmd = [
            "nft",
            "add",
            "element",
            self.table_family,
            self.table_name,
            sname,
            elem,
        ]
        self.recorded.append(cmd)
        return cmd


def create_backend(fw_cfg: dict, force_dry_run: bool = False) -> FirewallBackend:
    backend = "dry_run" if force_dry_run else str(fw_cfg.get("backend", "nftables")).strip().lower()
    family = str(fw_cfg.get("table_family", "inet"))
    table = str(fw_cfg.get("table_name", "tenebris"))
    if backend == "dry_run":
        return DryRunBackend(family, table)
    if backend == "nftables":
        return NftablesBackend(family, table)
    if backend == "iptables":
        return IptablesIpsetBackend()
    raise ValueError(f"Unsupported firewall backend: {backend}")
