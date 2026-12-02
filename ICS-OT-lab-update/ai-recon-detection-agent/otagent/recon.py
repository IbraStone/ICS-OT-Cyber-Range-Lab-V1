"""
Read-only reconnaissance of YOUR OWN lab.

Every function here only observes: it discovers hosts, enumerates open ports,
and reads device identity / register values. Nothing writes to a controller or
alters process state. That boundary is deliberate — reading a holding register
is enumeration; writing one is impact, and that is not done here.

Depends on:
  - nmap (with the standard NSE scripts shipped in Kali) for discovery.
  - pymodbus (optional) for read-only Modbus register reads.

If a dependency is missing, the function records that and returns cleanly so
the agent can keep going.
"""

import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass, field


@dataclass
class ReconResult:
    ok: bool
    summary: str
    raw: str = ""
    data: dict = field(default_factory=dict)


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def discover_hosts(cidr: str, timeout: int = 120) -> ReconResult:
    """Ping/ARP sweep a subnet to list live hosts. ATT&CK for ICS: T0846."""
    if not _have("nmap"):
        return ReconResult(False, "nmap not found on PATH")
    try:
        out = subprocess.run(
            ["nmap", "-sn", "-n", cidr],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ReconResult(False, f"host discovery timed out on {cidr}")
    hosts = [ln.split()[-1] for ln in out.stdout.splitlines()
             if ln.startswith("Nmap scan report for")]
    return ReconResult(True, f"{len(hosts)} live host(s) on {cidr}",
                       raw=out.stdout, data={"hosts": hosts})


def scan_ot_ports(host: str, timeout: int = 180) -> ReconResult:
    """
    TCP scan of common OT service ports on one host. Read-only.
    ATT&CK for ICS: T0840 (Network Connection Enumeration).
    Ports: 102 S7comm, 502 Modbus, 20000 DNP3, 44818 EtherNet/IP,
           47808 BACnet, 1911/4911 Niagara Fox, 2404 IEC-104.
    """
    if not _have("nmap"):
        return ReconResult(False, "nmap not found on PATH")
    # OT: 102 S7comm, 502 Modbus, 2222/44818 EtherNet/IP-CIP (Rockwell),
    # 20000 DNP3, 47808 BACnet, 1911/4911 Niagara Fox, 2404 IEC-104.
    # IT: 80/443 web HMI, 22 SSH, 3389 RDP (common on a Windows EWS).
    ports = "102,502,2222,44818,20000,47808,1911,4911,2404,80,443,22,3389"
    try:
        out = subprocess.run(
            ["nmap", "-Pn", "-n", "-sT", "-sV", "--version-light",
             "-p", ports, host],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ReconResult(False, f"port scan timed out on {host}")
    open_ports = [ln.strip() for ln in out.stdout.splitlines() if "/tcp" in ln and "open" in ln]
    return ReconResult(True, f"{len(open_ports)} open OT/IT port(s) on {host}",
                       raw=out.stdout, data={"open_ports": open_ports})


def modbus_identify(host: str, port: int = 502, unit: int = 1) -> ReconResult:
    """
    Read-only Modbus device identification + a small sample of holding
    registers, to confirm the endpoint speaks Modbus and infer the point map.
    ATT&CK for ICS: T0888 / T0861. Does NOT write.
    """
    try:
        from pymodbus.client import ModbusTcpClient  # type: ignore
    except Exception:
        return ReconResult(False, "pymodbus not installed (pip install pymodbus)")

    client = ModbusTcpClient(host=host, port=port, timeout=5)
    if not client.connect():
        return ReconResult(False, f"could not open Modbus TCP to {host}:{port}")
    try:
        # Read-only: first 10 holding registers as a fingerprint sample.
        rr = client.read_holding_registers(address=0, count=10, slave=unit)
        if hasattr(rr, "isError") and rr.isError():
            return ReconResult(True, f"{host}:{port} responded with a Modbus exception",
                               data={"exception": str(rr)})
        regs = getattr(rr, "registers", [])
        return ReconResult(True, f"{host}:{port} is Modbus; read {len(regs)} holding registers",
                           data={"holding_registers_0_9": regs})
    finally:
        client.close()


def enip_identify(host: str, port: int = 44818, timeout: int = 5) -> ReconResult:
    """
    Read-only EtherNet/IP identity probe (CIP 'List Identity', command 0x63).

    This is the standard, connectionless discovery request every EtherNet/IP
    device answers — RSLinx uses the same thing to find devices. It returns the
    device's identity (vendor, product name, revision, serial). It does NOT
    open a CIP connection, read tags, or touch I/O. Pure fingerprinting.

    Ideal for a 1794-AENTR FLEX I/O adapter, which answers with its product
    name and firmware revision.

    ATT&CK for ICS: T0888 (Remote System Information Discovery).
    """
    # 24-byte encapsulation header, no payload:
    #   command=0x0063, length=0, session=0, status=0, context=8x00, options=0
    req = struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"\x00" * 8, 0)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(req, (host, port))
        data, _ = sock.recvfrom(1024)
        sock.close()
    except socket.timeout:
        return ReconResult(False, f"no EtherNet/IP reply from {host}:{port} (UDP)")
    except OSError as e:
        return ReconResult(False, f"EtherNet/IP probe failed: {e}")

    try:
        off = 24                                   # skip encapsulation header
        off += 2                                   # item count
        off += 4                                   # item type id + item length
        off += 2                                   # encapsulation protocol version
        off += 16                                  # socket address (sin_family..zeros)
        vendor_id, device_type, product_code = struct.unpack_from("<HHH", data, off)
        off += 6
        rev_major, rev_minor = struct.unpack_from("<BB", data, off)
        off += 2
        off += 2                                   # device status word
        serial = struct.unpack_from("<I", data, off)[0]
        off += 4
        name_len = data[off]
        off += 1
        product_name = data[off:off + name_len].decode("ascii", "replace")
    except (struct.error, IndexError):
        return ReconResult(True, f"{host} answered EtherNet/IP but reply did not parse",
                           data={"raw_bytes": len(data)})

    vendor = "Rockwell Automation / Allen-Bradley" if vendor_id == 1 else f"Vendor {vendor_id}"
    info = {
        "vendor": vendor,
        "product_name": product_name,
        "revision": f"{rev_major}.{rev_minor}",
        "serial": f"0x{serial:08X}",
        "device_type": device_type,
        "product_code": product_code,
    }
    return ReconResult(
        True,
        f"{host} = {product_name} | rev {rev_major}.{rev_minor} | {vendor}",
        data=info,
    )
