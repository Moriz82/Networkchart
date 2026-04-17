"""Map (proto, port) pairs to friendly service names."""
from __future__ import annotations

from typing import Optional

# Curated list - covers the cases people actually want labelled in a dashboard.
# Anything not in here falls back to "TCP/<port>" or "UDP/<port>".
_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    119: "NNTP",
    123: "NTP",
    137: "NETBIOS",
    138: "NETBIOS",
    139: "NETBIOS",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP",
    179: "BGP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "SYSLOG",
    546: "DHCPv6",
    547: "DHCPv6",
    587: "SMTP-MSA",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "Oracle",
    1701: "L2TP",
    1723: "PPTP",
    1812: "RADIUS",
    1813: "RADIUS",
    1900: "SSDP",
    2049: "NFS",
    3128: "HTTP-Proxy",
    3306: "MySQL",
    3389: "RDP",
    3478: "STUN",
    3479: "STUN",
    3480: "STUN",
    4500: "IPSec-NAT",
    5060: "SIP",
    5061: "SIP-TLS",
    5222: "XMPP",
    5223: "XMPP-TLS",
    5228: "Google-Push",
    5353: "mDNS",
    5355: "LLMNR",
    5432: "Postgres",
    5683: "CoAP",
    5900: "VNC",
    6379: "Redis",
    6443: "k8s-API",
    6881: "BitTorrent",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    8883: "MQTT-TLS",
    9000: "HTTP-alt",
    9090: "HTTP-alt",
    9100: "JetDirect",
    9418: "Git",
    11211: "Memcached",
    27017: "MongoDB",
    51820: "WireGuard",
}


def resolve_service(proto: str, dst_port: Optional[int]) -> Optional[str]:
    """Return a friendly label for the service, or None if no port applies."""
    if dst_port is None:
        return None
    name = _KNOWN_PORTS.get(dst_port)
    if name is not None:
        return name
    return f"{proto}/{dst_port}"
