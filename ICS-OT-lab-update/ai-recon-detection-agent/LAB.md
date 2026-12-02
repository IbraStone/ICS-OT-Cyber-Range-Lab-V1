# AI-Assisted Recon & Detection Agent

This module adds an AI agent layer to the cyber range. An LLM-planned,
approval-gated agent performs **read-only** reconnaissance of the OT network,
crosses the lab's own segmentation the way a real attacker would, fingerprints
live industrial controllers, and the companion blue-team tooling catches the
"impact" techniques it never performs.

Built and exercised in **OT_DATACENTER**, the range's virtualized ICS
environment.

## The environment

OT_DATACENTER is segmented. The controllers sit on an isolated OT network,
behind a firewall, away from IT. One machine straddles both sides: the
engineering workstation (OT_ENG_WORKSTATION), the host that programs the PLCs.

Components:

- OT_PLC, OT_SCADA (control and supervisory layers)
- OT_ENG_WORKSTATION (engineering station: Studio 5000 / FactoryTalk)
- OT_FreeBSD Firewall (IT / OT segmentation)
- OT_SIEM (detection and log collection)
- OT_KALI (red-team box)
- Windows Server 2019 (IT / enterprise)

Live hardware:

- Allen-Bradley 1794-AENTR FLEX I/O adapter (EtherNet/IP, port 44818)
- Schneider M221 Modicon PLC (Modbus TCP, port 502)

## The exercise

The question: if an attacker lands on the engineering workstation, does the
segmentation still hold?

Starting from OT_KALI on the IT/lab side, with no direct route to the OT
network:

1. Gained a foothold on OT_ENG_WORKSTATION (the dual-homed engineering station).
2. Pivoted through it into the segmented OT network (reverse TCP/TLS tunnel out
   of the workstation, so inbound firewall rules do not stop it).
3. Reached and fingerprinted two controllers OT_KALI could never touch
   directly: the Schneider M221 (Modbus TCP) and the Allen-Bradley 1794-AENTR
   (EtherNet/IP).

The AI agent ran the reconnaissance: it planned each step with an LLM, waited
for operator approval, executed read-only, and logged every action to OT_SIEM
mapped to MITRE ATT&CK for ICS. Initial access and the tunnel were established
by a human; reconnaissance is what the agent automated.

## Findings

- **OT_ENG_WORKSTATION** exposed RDP (3389) and an IIS/FactoryTalk web console
  (80/443). It is the one host that sees both networks, which makes open remote
  access there the foothold that turns an IT intrusion into OT reach.
- **1794-AENTR**: EtherNet/IP (44818) and a web server (80) open, identified
  read-only via a CIP List Identity request.
- **M221**: Modbus TCP (502), identified read-only via a Modbus identity and a
  holding-register sample.

The lesson: the segmentation held until the engineering workstation fell. That
dual-homed host is the bridge between IT and the plant floor, and it is the
crown jewel.

## The agent (read-only by design)

Flow each step: the LLM planner proposes one action from a read-only
allow-list, the operator approves it, it runs read-only, and the result is
logged to the SIEM tagged with its ATT&CK for ICS technique.

| Step | Action | ATT&CK for ICS |
|------|--------|----------------|
| Discover | host sweep (nmap) | T0846 Remote System Discovery |
| Enumerate | OT / IT port scan | T0840 Network Connection Enumeration |
| Fingerprint | EtherNet/IP CIP List Identity | T0888 Remote System Information Discovery |
| Fingerprint | Modbus identity + register sample | T0888 / T0861 |

The executor is a hard allow-list. The agent never writes to a controller,
never changes logic or registers. These are the same protocols that run real
water, power and manufacturing plants, so impact stays human-driven. There is
no code path from the planning loop to a write action.

## Blue-team: write detection

The "impact" techniques are **detected, never performed**. `otagent/detect.py`
and `detection/ot_write_detection.rules` catch write attempts on the wire:

| On the wire | Mapped to |
|---|---|
| Modbus/TCP write function codes 5, 6, 15, 16, 22, 23 | T0855 Unauthorized Command Message |
| EtherNet/IP CIP write services (0x10, 0x4D, 0x53) | T0831 Manipulation of Control |

Reads (normal SCADA polling) are not flagged. Deploy the Suricata/Snort rules
on a SPAN of the OT segment for real-time alerts, or scan a capture offline:

```bash
python3 main.py --detect-pcap otcap.pcap --siem-host <OT_SIEM_ip>
```

Each detected write becomes a `detection` event in the activity log, tagged
with its technique, alongside the recon, so the timeline tells the whole story.
To generate test traffic, perform the write yourself with your own tools; this
module does not include attack tooling.

## Running it

See `README.md` for install and usage. Run only against the lab you own.
