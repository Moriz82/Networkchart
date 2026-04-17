"""Network interface enumeration with type detection (macOS + Linux)."""
from __future__ import annotations

import os
import platform
import socket
import subprocess
from dataclasses import asdict, dataclass
from typing import Optional

import psutil


@dataclass
class Interface:
    name: str
    description: str
    kind: str  # "wireless" | "wired" | "loopback" | "virtual" | "unknown"
    is_up: bool
    ipv4: Optional[str]

    def to_dict(self) -> dict:
        return asdict(self)


def parse_networksetup_output(text: str) -> dict[str, str]:
    """Parse `networksetup -listallhardwareports` into {device: hardware_port_name}."""
    result: dict[str, str] = {}
    current_port: Optional[str] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            current_port = None
            continue
        if line.startswith("Hardware Port:"):
            current_port = line.split(":", 1)[1].strip()
            continue
        if line.startswith("Device:") and current_port is not None:
            device = line.split(":", 1)[1].strip()
            result[device] = current_port
            continue
        if line.startswith("VLAN") or line.startswith("==="):
            break
    return result


def _macos_hardware_ports() -> dict[str, str]:
    if platform.system() != "Darwin":
        return {}
    try:
        out = subprocess.run(
            ["networksetup", "-listallhardwareports"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {}
    if out.returncode != 0:
        return {}
    return parse_networksetup_output(out.stdout)


def _classify(name: str, hardware_port: Optional[str]) -> str:
    if name == "lo" or name == "lo0" or name.startswith("loop"):
        return "loopback"
    if hardware_port:
        port_lower = hardware_port.lower()
        if "wi-fi" in port_lower or "airport" in port_lower or "wireless" in port_lower:
            return "wireless"
        if "ethernet" in port_lower or "thunderbolt" in port_lower:
            return "wired"
        if "bridge" in port_lower:
            return "virtual"
    # Linux: /sys/class/net/<name>/wireless is the canonical wireless test
    if platform.system() == "Linux":
        if os.path.isdir(f"/sys/class/net/{name}/wireless"):
            return "wireless"
        sys_path = f"/sys/class/net/{name}"
        if os.path.isdir(sys_path):
            try:
                if os.path.islink(f"{sys_path}/device"):
                    return "wired"
            except OSError:
                pass
    if name.startswith(("wlan", "wlp", "wifi", "ath", "wlx")):
        return "wireless"
    if name.startswith(("utun", "tun", "tap", "awdl", "llw", "anpi", "bridge", "ap", "vmenet", "docker", "veth", "virbr")):
        return "virtual"
    if name.startswith(("en", "eth", "enp", "ens", "eno")):
        return "wired"
    return "unknown"


def list_interfaces() -> list[Interface]:
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    hw_ports = _macos_hardware_ports()
    interfaces: list[Interface] = []
    for name, addr_list in addrs.items():
        ipv4 = next(
            (a.address for a in addr_list if a.family == socket.AF_INET),
            None,
        )
        st = stats.get(name)
        is_up = bool(st and st.isup)
        hw = hw_ports.get(name)
        kind = _classify(name, hw)
        description = hw or _default_description(kind, name)
        interfaces.append(
            Interface(
                name=name,
                description=description,
                kind=kind,
                is_up=is_up,
                ipv4=ipv4,
            )
        )
    interfaces.sort(key=_sort_key)
    return interfaces


def _default_description(kind: str, name: str) -> str:
    return {
        "wireless": "Wireless",
        "wired": "Wired",
        "loopback": "Loopback",
        "virtual": "Virtual",
        "unknown": "Interface",
    }.get(kind, "Interface") + f" ({name})"


def _sort_key(iface: Interface) -> tuple:
    kind_rank = {
        "wireless": 0,
        "wired": 1,
        "virtual": 2,
        "loopback": 3,
        "unknown": 4,
    }.get(iface.kind, 5)
    return (kind_rank, iface.name)


def pick_default_interface(interfaces: list[Interface]) -> Optional[str]:
    """Pick the most useful default interface to capture on."""

    def score(iface: Interface) -> tuple:
        kind_rank = {
            "wireless": 0,
            "wired": 1,
            "virtual": 2,
            "loopback": 4,
            "unknown": 3,
        }.get(iface.kind, 5)
        has_ip = 0 if iface.ipv4 else 1
        return (kind_rank, has_ip, iface.name)

    candidates = [i for i in interfaces if i.is_up and i.kind != "loopback"]
    if not candidates:
        return None
    candidates.sort(key=score)
    return candidates[0].name
