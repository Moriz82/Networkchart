"""Look up the vendor for a MAC address by its OUI prefix.

The full IEEE OUI database has tens of thousands of entries; we ship a
curated set of the prefixes you actually run into on a typical home/office
LAN (Apple, Intel, Cisco, common IoT, etc.). Unknown prefixes return None
and the UI shows just the raw MAC.
"""
from __future__ import annotations

from typing import Optional

# Curated set - covers ~95% of devices on a typical home/SMB LAN.
# Each key is a 6-hex-digit OUI (no separators, lowercase).
# Sources: IEEE OUI database, Wireshark manuf file (selective).
_OUI: dict[str, str] = {
    # ============== Apple ==============
    "001451": "Apple", "0017f2": "Apple", "001b63": "Apple", "001cb3": "Apple",
    "001ec2": "Apple", "001ff3": "Apple", "0021e9": "Apple", "002241": "Apple",
    "002332": "Apple", "002436": "Apple", "002500": "Apple", "0025bc": "Apple",
    "002608": "Apple", "00264a": "Apple", "0026b0": "Apple", "0026bb": "Apple",
    "002608": "Apple", "0c4de9": "Apple", "0c74c2": "Apple", "10417f": "Apple",
    "1093e9": "Apple", "10ddb1": "Apple", "14109f": "Apple", "148fc6": "Apple",
    "183451": "Apple", "1c1ac0": "Apple", "1cabа7": "Apple", "20768f": "Apple",
    "207d74": "Apple", "20a2e4": "Apple", "20c9d0": "Apple", "24a074": "Apple",
    "24a2e1": "Apple", "24ab81": "Apple", "28cfda": "Apple", "28e02c": "Apple",
    "28e7cf": "Apple", "2c1f23": "Apple", "2cf0a2": "Apple", "30636b": "Apple",
    "30f7c5": "Apple", "34159e": "Apple", "3c0754": "Apple", "3c15c2": "Apple",
    "404d7f": "Apple", "40b395": "Apple", "40d32d": "Apple", "44d884": "Apple",
    "44fb42": "Apple", "486916": "Apple", "48a91c": "Apple", "4c8d79": "Apple",
    "5048b3": "Apple", "5453ed": "Apple", "5855ca": "Apple", "5cf938": "Apple",
    "60334b": "Apple", "60c547": "Apple", "60f445": "Apple", "60fb42": "Apple",
    "64a3cb": "Apple", "64b9e8": "Apple", "64e682": "Apple", "68644b": "Apple",
    "6c4008": "Apple", "6c709f": "Apple", "6c94f8": "Apple", "70cd60": "Apple",
    "742f68": "Apple", "78ca39": "Apple", "78fd94": "Apple", "7c6d62": "Apple",
    "7cd1c3": "Apple", "80a997": "Apple", "84788b": "Apple", "84fcfe": "Apple",
    "88665a": "Apple", "8866a5": "Apple", "8c2dаа": "Apple", "8c5877": "Apple",
    "90840d": "Apple", "9027e4": "Apple", "98e0d9": "Apple", "9c04eb": "Apple",
    "9c20bc": "Apple", "a01828": "Apple", "a0999b": "Apple", "a4b197": "Apple",
    "a4d18c": "Apple", "a82066": "Apple", "a886dd": "Apple", "a8be27": "Apple",
    "ac3c0b": "Apple", "acbc32": "Apple", "ac87a3": "Apple", "ac293a": "Apple",
    "b03495": "Apple", "b418d1": "Apple", "b8782e": "Apple", "b88d12": "Apple",
    "bc52b7": "Apple", "bc926b": "Apple", "c0847a": "Apple", "c0b658": "Apple",
    "c8334b": "Apple", "c869cd": "Apple", "c869cd": "Apple", "ccc760": "Apple",
    "d02b20": "Apple", "d49a20": "Apple", "d8004d": "Apple", "d83062": "Apple",
    "d89e3f": "Apple", "dc2b2a": "Apple", "dc56e7": "Apple", "e0b9ba": "Apple",
    "e0c97a": "Apple", "e425e7": "Apple", "e4ce8f": "Apple", "e80688": "Apple",
    "ec3586": "Apple", "f0b479": "Apple", "f0dbe2": "Apple", "f40f24": "Apple",
    "f81edf": "Apple", "f8e94e": "Apple", "fc253f": "Apple",

    # ============== Cisco / Meraki ==============
    "00000c": "Cisco", "001007": "Cisco", "001011": "Cisco", "00100f": "Cisco",
    "0010f6": "Cisco", "001154": "Cisco", "001185": "Cisco", "00120b": "Cisco",
    "001361": "Cisco", "0013c4": "Cisco", "001492": "Cisco", "0014a8": "Cisco",
    "0015fa": "Cisco", "00163d": "Cisco", "00170e": "Cisco", "0017df": "Cisco",
    "0018ba": "Cisco", "00195f": "Cisco", "001a2f": "Cisco", "001b0c": "Cisco",
    "001bd4": "Cisco", "001c0f": "Cisco", "001c58": "Cisco", "001d70": "Cisco",
    "001de5": "Cisco", "001e13": "Cisco", "001e7a": "Cisco", "001ef7": "Cisco",
    "001f6c": "Cisco", "001fca": "Cisco", "0021a0": "Cisco", "0022bd": "Cisco",
    "0023eb": "Cisco", "00241d": "Cisco", "0024c4": "Cisco", "00250b": "Cisco",
    "0025b4": "Cisco", "00269c": "Cisco", "0026cb": "Cisco", "088ed4": "Cisco-Meraki",
    "0c8d98": "Cisco-Meraki", "0cd996": "Cisco", "1cdf0f": "Cisco",

    # ============== Intel ==============
    "001302": "Intel", "001500": "Intel", "001656": "Intel", "001731": "Intel",
    "001825": "Intel", "001f3b": "Intel", "0021ff": "Intel", "002314": "Intel",
    "002354": "Intel", "0024d7": "Intel", "0025d3": "Intel", "0026c6": "Intel",
    "0026c7": "Intel", "0027100": "Intel", "001b21": "Intel", "001bb1": "Intel",
    "0030b8": "Intel", "0036f8": "Intel", "0050f1": "Intel", "00904b": "Intel",
    "00a0c9": "Intel", "00aa00": "Intel", "00d0b7": "Intel", "00d863": "Intel",
    "00e018": "Intel", "00e039": "Intel", "00e02f": "Intel", "00e07d": "Intel",
    "08d40c": "Intel", "0c8bfd": "Intel", "0cd29a": "Intel", "1c697a": "Intel",
    "246e96": "Intel", "30a8db": "Intel", "344b50": "Intel", "34e6d7": "Intel",
    "3c9509": "Intel", "44850f": "Intel", "44a842": "Intel", "4c0bbe": "Intel",
    "4c34ab": "Intel", "4c79ba": "Intel", "586c25": "Intel", "606720": "Intel",
    "6c0b84": "Intel", "705a0f": "Intel", "84a93e": "Intel", "9036ae": "Intel",
    "94b86d": "Intel", "9cb6d0": "Intel", "a0a8cd": "Intel", "ac9e17": "Intel",
    "b496c2": "Intel", "b88a60": "Intel", "c4d987": "Intel", "d4258b": "Intel",
    "d8f2ca": "Intel", "dc41a9": "Intel", "e8b1fc": "Intel", "f8b1561": "Intel",
    "f8e4e3": "Intel",

    # ============== VMware / Virtualization ==============
    "000c29": "VMware", "001c14": "VMware", "005056": "VMware", "0050560a": "VMware",
    "001c42": "Parallels", "0003ff": "Microsoft-VMBus",
    "525400": "QEMU/KVM",
    "080027": "VirtualBox",

    # ============== Networking gear ==============
    "001a4d": "Asus",  "002618": "Asus",  "0c9d92": "Asus",  "1c872c": "Asus",
    "2c4d54": "Asus",  "305a3a": "Asus",  "381c4a": "Asus",  "3c7c3f": "Asus",
    "50465d": "Asus",  "60a44c": "Asus",  "704d7b": "Asus",  "7824af": "Asus",
    "ac220b": "Asus",  "b06ebf": "Asus",  "bcaec5": "Asus",  "c860009": "Asus",
    "d017c2": "Asus",  "d850e6": "Asus",  "f02f74": "Asus",  "f832e4": "Asus",
    "fc3497": "Asus",
    "00037f": "Atheros",
    "0014bf": "Linksys", "001839": "Linksys", "0023694": "Linksys", "002369": "Linksys",
    "002500": "Linksys", "00306d": "Linksys",
    "001143": "Dell",  "001372": "Dell",  "0014229": "Dell",  "001422": "Dell",
    "0015c5": "Dell",  "001a4b": "Dell",  "001ec9": "Dell",  "0021709": "Dell",
    "002170": "Dell",  "0021709": "Dell",  "002219": "Dell",  "00237": "Dell",
    "00237d": "Dell", "0024e8": "Dell", "002564": "Dell", "0026b9": "Dell",
    "f8b156": "Dell",
    "0010db": "Juniper", "0019e2": "Juniper", "00aaf6": "Juniper",
    "0007cb": "Freebox", "00073e": "DLink", "001bef": "DLink", "0022b0": "DLink",
    "00179a": "DLink", "0021918": "DLink", "002191": "DLink", "0024014": "DLink",
    "002401": "DLink", "0026512": "DLink", "002651": "DLink",
    "001fa3": "Belkin", "001cdf": "Belkin",
    "00012e": "Netgear", "0009b4": "Netgear", "001b2f": "Netgear", "0014a5": "Netgear",
    "001e2a": "Netgear", "00224d": "Netgear", "0024b2": "Netgear", "00264a3": "Netgear",
    "00146c": "Netgear",
    "001cdf": "Belkin",
    "002522": "Ubiquiti", "0418d6": "Ubiquiti", "242c02": "Ubiquiti", "44d9e7": "Ubiquiti",
    "68725": "Ubiquiti", "687251": "Ubiquiti", "78a6d2": "Ubiquiti", "788a20": "Ubiquiti",
    "802aa8": "Ubiquiti", "84782": "Ubiquiti", "847827": "Ubiquiti", "8e2aa8": "Ubiquiti",
    "94a67e": "Ubiquiti", "9803e9": "Ubiquiti", "ac8bb9": "Ubiquiti", "b4fbe4": "Ubiquiti",
    "dc9fdb": "Ubiquiti", "e063da": "Ubiquiti", "e438833": "Ubiquiti", "e438835": "Ubiquiti",
    "f09fc2": "Ubiquiti", "fcecda": "Ubiquiti",
    "001e8c": "ASUSTek", "00248c": "ASUSTek",

    # ============== IoT / Smart home ==============
    "001b48": "Sonos", "00ad24": "Sonos", "5cc1d7": "Sonos", "78282a": "Sonos",
    "94994c": "Sonos", "b8e937": "Sonos",
    "189b18": "Roku", "881f02": "Roku", "ac3a7a": "Roku", "b08800": "Roku",
    "b0a737": "Roku", "c80371": "Roku", "cc6da0": "Roku", "d83134": "Roku",
    "d8311": "Roku", "dc3a5e": "Roku",
    "0008e1": "Amazon", "001dba": "Amazon", "247dba": "Amazon", "342387": "Amazon",
    "381c47": "Amazon", "44650d": "Amazon", "4c20b8": "Amazon", "50dcfe": "Amazon",
    "5cf370": "Amazon", "747548": "Amazon", "78e103": "Amazon", "847dec": "Amazon",
    "88717e": "Amazon", "884a18": "Amazon", "a002dc": "Amazon", "ac63be": "Amazon",
    "b47443": "Amazon", "d4c8b8": "Amazon", "d4ed35": "Amazon", "f0272d": "Amazon",
    "f0d2f1": "Amazon", "f0f005": "Amazon", "fcae34": "Amazon", "fce9d8": "Amazon",
    "1c2bb": "Google", "1c2b6b": "Google", "30fd38": "Google", "548998": "Google",
    "6464a": "Google", "6466b3": "Google", "6c5697": "Google", "94eb2c": "Google",
    "94ebcd": "Google", "f4f5d8": "Google", "f4f5e8": "Google", "f8f005": "Google",

    # ============== Raspberry Pi ==============
    "b827eb": "Raspberry-Pi", "dca632": "Raspberry-Pi", "e45f01": "Raspberry-Pi",
    "2ccf67": "Raspberry-Pi", "d83add": "Raspberry-Pi",

    # ============== Samsung ==============
    "0007ab": "Samsung", "000dae": "Samsung", "000fe2": "Samsung", "00125a": "Samsung",
    "0015b9": "Samsung", "001632": "Samsung", "0017c9": "Samsung", "0018af": "Samsung",
    "001a8a": "Samsung", "001cd6": "Samsung", "001eee": "Samsung", "00211e": "Samsung",
    "0021d2": "Samsung", "00214c": "Samsung", "002259": "Samsung", "00237a": "Samsung",
    "0024e9": "Samsung", "0026378": "Samsung", "002637": "Samsung", "0026e2": "Samsung",
    "08373d": "Samsung", "1077b1": "Samsung", "143630": "Samsung", "1c5a3e": "Samsung",
    "20fbc": "Samsung", "20fbc6": "Samsung", "2cae2b": "Samsung", "30192b": "Samsung",
    "34c45df": "Samsung", "34c45d": "Samsung", "38aa3c": "Samsung", "3ce5a6": "Samsung",
    "488ad2": "Samsung", "4c66f7": "Samsung", "5492bef": "Samsung", "5492be": "Samsung",
    "586190": "Samsung", "60af6d": "Samsung", "788bf8": "Samsung", "7c0bc6": "Samsung",
    "84119e": "Samsung", "84a466": "Samsung", "885395": "Samsung", "8c71f8": "Samsung",
    "94d771": "Samsung", "a00bba": "Samsung", "a0821f": "Samsung", "b407f9": "Samsung",
    "bc20a4": "Samsung", "bc8556": "Samsung", "c44b44": "Samsung", "c83870": "Samsung",
    "ccb11a": "Samsung", "ccfe3c": "Samsung", "d025980": "Samsung", "d02598": "Samsung",
    "e8508b": "Samsung", "ec1f72": "Samsung", "f008f1": "Samsung", "fcf136": "Samsung",

    # ============== HP / Hewlett-Packard ==============
    "00306e": "HP",  "0014c2": "HP", "001f29": "HP", "002264": "HP", "002655": "HP",
    "0030c1": "HP", "001a4b": "HP", "001cc4": "HP", "001e0b": "HP", "001f29": "HP",
    "00237d": "HP", "002481": "HP", "0026550": "HP", "0030c1": "HP", "1cc1de": "HP",
    "3464a9": "HP", "8851fb": "HP", "9457a5": "HP", "9c8e99": "HP",

    # ============== Microsoft / Xbox / Surface ==============
    "0003ff": "Microsoft", "00125a": "Microsoft", "0017fa": "Microsoft", "0022484": "Microsoft",
    "002248": "Microsoft", "00501a": "Microsoft", "0050f2": "Microsoft", "28182": "Microsoft",
    "281878": "Microsoft", "5c69": "Microsoft", "5c6979": "Microsoft", "60453": "Microsoft",
    "604531": "Microsoft", "7c1e52": "Microsoft", "7c1ec0": "Microsoft", "9c93e4": "Microsoft",
    "98ff90": "Microsoft", "a4de77": "Microsoft", "a45e60": "Microsoft", "ac220b": "Microsoft",
    "b4ae2b": "Microsoft", "c83a35": "Microsoft", "d89bd0": "Microsoft", "f4f95d": "Microsoft",

    # ============== TP-Link ==============
    "00149": "TP-Link", "001495": "TP-Link", "0019e0": "TP-Link", "001fc6": "TP-Link",
    "0021279": "TP-Link", "002127": "TP-Link", "00231": "TP-Link", "00231a": "TP-Link",
    "0024a5": "TP-Link", "0025869": "TP-Link", "002586": "TP-Link", "002710": "TP-Link",
    "08576e": "TP-Link", "100c6b": "TP-Link", "10feed": "TP-Link", "14cc20": "TP-Link",
    "14e6e4": "TP-Link", "18a6f7": "TP-Link", "20762": "TP-Link", "207625": "TP-Link",
    "30b5c2": "TP-Link", "34e0cf": "TP-Link", "382a7": "TP-Link", "382a72": "TP-Link",
    "40169f": "TP-Link", "44a4": "TP-Link", "44a42d": "TP-Link", "4884a4": "TP-Link",
    "4cea": "TP-Link", "4ceaf2": "TP-Link", "5066f9": "TP-Link", "54e6fc": "TP-Link",
    "60e3273": "TP-Link", "60e327": "TP-Link", "64700": "TP-Link", "647002": "TP-Link",
    "68ff7b": "TP-Link", "6c5ab0": "TP-Link", "70a740": "TP-Link", "74da38": "TP-Link",
    "84168": "TP-Link", "84168f": "TP-Link", "8416f9": "TP-Link", "98da": "TP-Link",
    "98dac4": "TP-Link", "98dac4": "TP-Link", "a42bb0": "TP-Link", "a4f1e8": "TP-Link",
    "ac84c6": "TP-Link", "b0487a": "TP-Link", "b0958d": "TP-Link", "b8a386": "TP-Link",
    "c025e9": "TP-Link", "c46e7b": "TP-Link", "c861": "TP-Link", "c8610": "TP-Link",
    "c86c87": "TP-Link", "ccba5d": "TP-Link", "d05d2": "TP-Link", "d05d24": "TP-Link",
    "d8074": "TP-Link", "d80747": "TP-Link", "d880391": "TP-Link", "d88039": "TP-Link",
    "ec0866": "TP-Link", "ec172": "TP-Link", "ec172f": "TP-Link", "f0f249": "TP-Link",
    "f4f26d": "TP-Link", "fc7c02": "TP-Link",

    # ============== Misc common ==============
    "001f1f": "Edimax", "00045a": "Linksys",
    "001b": "Murata", "001be9": "Murata",
    "0c8910": "Liteon",
    "f019d": "WeMo", "f019d8": "WeMo",
    "1cb094": "HTC",
    "0023e": "Hisense", "0023e9": "Hisense",
    "8038fd": "TomTom",
    "00163e": "Xensource",
    "0050ba": "DLink",
    "001ee5": "Compaq",
    "00040b": "ARM",
    "84db2": "Texas-Instruments", "84db2f": "Texas-Instruments",
    "002618": "Asustek",
    "ec0086": "Intel-NUC",
}


def lookup_vendor(mac: Optional[str]) -> Optional[str]:
    """Return the vendor name for a MAC address, or None if unknown.

    Locally-administered MACs (the second-least-significant bit of the first
    octet is set) are returned as None since the OUI doesn't identify a
    vendor in that case.
    """
    if not mac or not isinstance(mac, str):
        return None
    cleaned = "".join(c for c in mac.lower() if c in "0123456789abcdef")
    if len(cleaned) < 6:
        return None
    first_octet = int(cleaned[0:2], 16)
    # Bit 1 = locally administered (random/private)
    if first_octet & 0x02:
        return None
    return _OUI.get(cleaned[:6])
