"""CLI entry point for Networkchart."""
from __future__ import annotations

import argparse
import logging
import os
import socket
import sys

import psutil
import uvicorn

from networkchart.capture import CaptureWorker
from networkchart.hosts import HostStore
from networkchart.insights import InsightsStore
from networkchart.interfaces import list_interfaces, pick_default_interface
from networkchart.stats import StatsStore
from networkchart.web import build_app


def _local_ips_on(interface: str) -> list[str]:
    """Return all IPv4/IPv6 addresses bound to the named interface."""
    out: list[str] = []
    addrs = psutil.net_if_addrs().get(interface, [])
    for a in addrs:
        if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
            # strip ipv6 zone id like fe80::1%wlan0
            ip = a.address.split("%", 1)[0]
            out.append(ip)
    return out


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="networkchart",
        description="Live web dashboard for packet capture statistics.",
    )
    parser.add_argument(
        "-i", "--interface",
        help="Network interface to capture on (default: first wireless, then wired)",
    )
    parser.add_argument(
        "-f", "--filter",
        help="Optional BPF filter expression (e.g. 'tcp port 443')",
    )
    parser.add_argument(
        "-p", "--port",
        type=int, default=8088,
        help="HTTP port to bind to (default: 8088)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to (default: 127.0.0.1; localhost only)",
    )
    parser.add_argument(
        "-w", "--window",
        type=int, default=300,
        help="Rolling-window size in seconds (default: 300)",
    )
    parser.add_argument(
        "--no-autostart",
        action="store_true",
        help="Don't auto-start capture; wait for the user to press Start in the UI.",
    )
    parser.add_argument(
        "--monitor",
        action="store_true",
        help="Enable Wi-Fi monitor mode (Linux+mt76 / specific drivers; not on stock macOS).",
    )
    parser.add_argument(
        "--no-promisc",
        action="store_true",
        help="Disable promiscuous mode (default is on).",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit",
    )
    return parser.parse_args(argv)


def _print_interfaces() -> None:
    ifaces = list_interfaces()
    default = pick_default_interface(ifaces)
    print(f"{'NAME':12s} {'KIND':10s} {'STATE':6s} {'IPv4':16s} DESCRIPTION")
    for i in ifaces:
        marker = "*" if i.name == default else " "
        state = "up" if i.is_up else "down"
        print(f"{marker}{i.name:11s} {i.kind:10s} {state:6s} {(i.ipv4 or '-'):16s} {i.description}")
    if default:
        print(f"\n* = default interface ({default})")


def _check_privileges() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.stderr.write(
            "[networkchart] WARNING: not running as root.\n"
            "  Packet capture on macOS/Linux normally requires elevated privileges.\n"
            "  If capture fails to start, re-run with: sudo .venv/bin/networkchart\n"
        )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.list_interfaces:
        _print_interfaces()
        return 0

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    _check_privileges()

    store = StatsStore(window_seconds=args.window)
    hosts = HostStore()
    interface = args.interface or pick_default_interface(list_interfaces())
    if interface is None:
        sys.stderr.write("[networkchart] no usable network interface found.\n")
        return 1
    # Drop the local sniffer host's own traffic from InsightsStore so a noisy
    # local process (e.g. a vuln scanner) can't drown out other LAN devices.
    self_ips = _local_ips_on(interface)
    insights = InsightsStore(max_events=2000, exclude_clients=self_ips)
    worker = CaptureWorker(
        store=store,
        hosts=hosts,
        extra_handlers=[lambda pkt: insights.observe(pkt, timestamp=__import__("time").time())],
    )

    app = build_app(
        store=store,
        worker=worker,
        hosts=hosts,
        insights=insights,
        default_interface=interface,
    )

    if not args.no_autostart:
        worker.start(
            interface=interface,
            bpf_filter=args.filter,
            promisc=not args.no_promisc,
            monitor=args.monitor,
        )
        status = worker.status()
        if not status["running"]:
            sys.stderr.write(
                f"[networkchart] failed to start capture on {interface}: {status['error']}\n"
            )

    print(f"[networkchart] dashboard at http://{args.host}:{args.port}/")
    print(
        f"[networkchart] capturing on {interface} (filter={args.filter or 'none'}, "
        f"promisc={not args.no_promisc}, monitor={args.monitor})"
    )
    if args.monitor:
        print(
            "[networkchart] WARNING monitor mode active - only sniff networks "
            "you own or have permission to monitor."
        )
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    finally:
        worker.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
