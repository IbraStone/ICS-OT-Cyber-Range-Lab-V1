"""
Passive OT write-detection (DEFENSIVE / blue-team).

Reads a packet capture and flags attempts to WRITE to a controller:
  - Modbus/TCP write function codes 5, 6, 15, 16, 22, 23
  - EtherNet/IP CIP write services (Set_Attribute_Single 0x10,
    Write Tag 0x4D, Write Tag Fragmented 0x53)

It never sends anything. It only parses traffic you captured (e.g. with
tcpdump on a mirror/SPAN port or on the Kali tap) and raises alerts, mapped to
MITRE ATT&CK for ICS. Use it to prove your SIEM/IDS would catch a write, and to
feed the agent's activity log the same way a detection would.

No third-party dependencies: a minimal pcap parser (Ethernet II / IPv4 / TCP).
Capture to classic pcap format, e.g.:
    sudo tcpdump -i <iface> -w otcap.pcap 'tcp port 502 or tcp port 44818'
"""

import struct
from dataclasses import dataclass, field

# Modbus request function codes that WRITE to the device.
MODBUS_WRITE_FC = {
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
    0x16: "Mask Write Register",
    0x17: "Read/Write Multiple Registers",
}

# CIP service codes that WRITE (request side; high bit 0).
CIP_WRITE_SVC = {
    0x10: "Set_Attribute_Single",
    0x4D: "Write Tag",
    0x53: "Write Tag Fragmented",
}

MODBUS_PORT = 502
ENIP_PORT = 44818


@dataclass
class Alert:
    technique: str          # ATT&CK for ICS id
    technique_name: str
    protocol: str
    summary: str
    src: str = ""
    dst: str = ""
    detail: dict = field(default_factory=dict)


def _iter_tcp_payloads(pcap_bytes: bytes):
    """Yield (src_ip, dst_ip, src_port, dst_port, payload) for each TCP segment."""
    if len(pcap_bytes) < 24:
        return
    magic = pcap_bytes[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        little = magic == b"\xd4\xc3\xb2\xa1"
    else:
        return  # not a classic pcap (pcapng not supported here)
    en = "<" if little else ">"
    linktype = struct.unpack_from(en + "I", pcap_bytes, 20)[0]
    off = 24
    n = len(pcap_bytes)
    while off + 16 <= n:
        _, _, incl, _ = struct.unpack_from(en + "IIII", pcap_bytes, off)
        off += 16
        if off + incl > n:
            break
        pkt = pcap_bytes[off:off + incl]
        off += incl
        p = 0
        if linktype == 1:            # Ethernet II
            if len(pkt) < 14:
                continue
            eth_type = struct.unpack_from(">H", pkt, 12)[0]
            p = 14
            while eth_type == 0x8100 and len(pkt) >= p + 4:  # VLAN tag(s)
                eth_type = struct.unpack_from(">H", pkt, p + 2)[0]
                p += 4
            if eth_type != 0x0800:   # IPv4 only
                continue
        elif linktype == 101:        # raw IP
            pass
        else:
            continue
        if len(pkt) < p + 20:
            continue
        ver_ihl = pkt[p]
        if (ver_ihl >> 4) != 4:
            continue
        ihl = (ver_ihl & 0x0F) * 4
        proto = pkt[p + 9]
        src_ip = ".".join(str(b) for b in pkt[p + 12:p + 16])
        dst_ip = ".".join(str(b) for b in pkt[p + 16:p + 20])
        if proto != 6:               # TCP
            continue
        t = p + ihl
        if len(pkt) < t + 20:
            continue
        src_port, dst_port = struct.unpack_from(">HH", pkt, t)
        data_off = (pkt[t + 12] >> 4) * 4
        payload = pkt[t + data_off:]
        if payload:
            yield src_ip, dst_ip, src_port, dst_port, payload


def _check_modbus(payload: bytes):
    # MBAP: txn(2) proto(2) len(2) unit(1) then PDU; proto id must be 0.
    if len(payload) < 8:
        return None
    proto_id = struct.unpack_from(">H", payload, 2)[0]
    if proto_id != 0:
        return None
    fc = payload[7]
    if fc in MODBUS_WRITE_FC:
        detail = {"function_code": fc, "unit_id": payload[6]}
        if fc in (0x05, 0x06) and len(payload) >= 10:
            detail["address"] = struct.unpack_from(">H", payload, 8)[0]
        return fc, MODBUS_WRITE_FC[fc], detail
    return None


def _check_cip_write(payload: bytes):
    # ENIP SendRRData(0x6F)/SendUnitData(0x70); then walk CPF to the CIP service.
    if len(payload) < 24:
        return None
    command = struct.unpack_from("<H", payload, 0)[0]
    if command not in (0x6F, 0x70):
        return None
    # ENIP header 24B, interface handle 4B, timeout 2B, item count 2B
    i = 24 + 4 + 2
    if len(payload) < i + 2:
        return None
    item_count = struct.unpack_from("<H", payload, i)[0]
    i += 2
    for _ in range(min(item_count, 4)):
        if len(payload) < i + 4:
            return None
        type_id, length = struct.unpack_from("<HH", payload, i)
        i += 4
        if type_id in (0x00B2, 0x00B1):     # unconnected / connected data item
            if length >= 1 and len(payload) > i:
                svc = payload[i] & 0x7F     # strip reply bit
                if svc in CIP_WRITE_SVC:
                    return svc, CIP_WRITE_SVC[svc], {"cip_service": hex(svc)}
            return None
        i += length
    return None


def scan_pcap(path: str) -> list[Alert]:
    """Parse a pcap and return write-attempt alerts. Read-only."""
    with open(path, "rb") as f:
        data = f.read()
    alerts: list[Alert] = []
    for src, dst, sp, dp, payload in _iter_tcp_payloads(data):
        if dp == MODBUS_PORT:
            hit = _check_modbus(payload)
            if hit:
                fc, name, detail = hit
                alerts.append(Alert(
                    "T0855", "Unauthorized Command Message", "Modbus/TCP",
                    f"Modbus WRITE to {dst}: FC {fc} ({name})",
                    src=src, dst=dst, detail=detail))
        if dp == ENIP_PORT:
            hit = _check_cip_write(payload)
            if hit:
                svc, name, detail = hit
                alerts.append(Alert(
                    "T0831", "Manipulation of Control", "EtherNet/IP (CIP)",
                    f"CIP WRITE to {dst}: {name} ({hex(svc)})",
                    src=src, dst=dst, detail=detail))
    return alerts
