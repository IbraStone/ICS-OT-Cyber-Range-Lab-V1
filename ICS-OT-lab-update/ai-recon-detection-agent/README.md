# OT Recon Agent

An AI-assisted **reconnaissance** agent for an isolated OT (industrial control
system) lab. It plans recon steps with an LLM, asks the operator to approve each
one, performs **read-only** discovery and device fingerprinting, and logs every
action to a SIEM, tagged with MITRE ATT&CK for ICS.

It is the red-team *brain and bookkeeping*. Exploitation is run by a human —
the agent only observes.

> Built and tested in **OT_DATACENTER**, a virtualized ICS lab (PLC, SCADA,
> engineering workstation, firewall, SIEM and a Kali attack box), against a live
> Allen-Bradley EtherNet/IP adapter and a Schneider Modbus PLC.

---

## Why the boundary is where it is

OT protocols like EtherNet/IP and Modbus are the same ones running in real water,
power and manufacturing plants. Code that autonomously *writes* to a controller is
portable straight out of a lab, so this agent only **reads**: it discovers hosts,
enumerates ports, and reads device identity. Reading a register or an identity
object is enumeration; writing one is impact — and impact stays manual, performed
by a human, never by the agent.

The executor is a hard allow-list. If the planner ever proposes anything outside
the read-only set, the agent refuses it and logs the refusal. There is no code
path from the planning loop to a write/impact action.

---

## What it does

| Step | Action | Protocol / tool | ATT&CK for ICS |
|------|--------|-----------------|----------------|
| Discover | `discover_hosts` | ICMP sweep (nmap) | **T0846** Remote System Discovery |
| Enumerate | `scan_ot_ports` | TCP scan of OT/IT ports (nmap) | **T0840** Network Connection Enumeration |
| Fingerprint | `enip_identify` | EtherNet/IP CIP *List Identity* (read-only) | **T0888** Remote System Information Discovery |
| Fingerprint | `modbus_identify` | Modbus TCP identity + register sample (read-only) | **T0888** / **T0861** |

Each step is: **planned by an LLM → approved by the operator → executed read-only
→ logged to the SIEM with its ATT&CK tag.**

Ports enumerated include EtherNet/IP (2222, 44818), Modbus (502), S7comm (102),
DNP3 (20000), BACnet (47808), Niagara Fox (1911/4911), IEC-104 (2404), plus
common IT services (22, 80, 443, 3389).

---

## Blue-team: write detection

The recon side is read-only, and the "impact" techniques (writing to a
controller) are **detected, never performed**. `otagent/detect.py` plus
`detection/ot_write_detection.rules` catch write attempts on the wire:

| On the wire | Mapped to |
|---|---|
| Modbus/TCP write FCs 5, 6, 15, 16, 22, 23 | **T0855** Unauthorized Command Message |
| EtherNet/IP CIP write services (0x10, 0x4D, 0x53) | **T0831** Manipulation of Control |

```bash
# scan a capture for controller writes; alerts logged to the SIEM, read-only
python3 main.py --detect-pcap otcap.pcap --siem-host 10.0.0.50
```

Deploy the Suricata/Snort rules on a SPAN of the OT segment to alert in real
time. See `detection/README.md`. The write itself (to generate test traffic)
you run yourself with your own tools; this project does not include attack
tooling.

## Working across network segmentation

A well-built OT environment segments the control network away from IT, so the
attack box usually **cannot** reach the controllers directly — only a dual-homed
host (typically the engineering workstation) can see both sides.

This agent is network-agnostic: it scans whatever subnet you point it at, through
whatever route exists. Establishing that route — gaining a foothold on the
dual-homed host and standing up a tunnel — is a **human** step, done with the
operator's own access and standard tooling (e.g. Ligolo-ng). Once a route to the
OT segment exists, the agent performs its read-only recon through it, unchanged.
Initial access is a human decision; recon is what you automate.

---

## Install

On the attack box (Kali or similar):

```bash
sudo apt update && sudo apt install -y nmap
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Run

Offline dry run (exercises the loop + logging, no scanning):

```bash
python3 main.py --provider echo --auto-approve --max-steps 4
```

Real recon against **your** lab, approving each step, shipping to the SIEM:

```bash
python3 main.py \
  --provider anthropic \
  --lab-cidr 10.0.0.0/24 \
  --target 10.0.0.70 \
  --siem-host 10.0.0.50
```

Key flags:

| Flag | Purpose |
|------|---------|
| `--provider` | `echo` (offline, scripted) or `anthropic` (live LLM planner) |
| `--lab-cidr` | subnet to enumerate in the discovery step |
| `--target` | specific host for the port-scan / identify steps |
| `--siem-host` | SIEM syslog collector (UDP 514) |
| `--max-steps` | step budget |
| `--auto-approve` | skip the approval prompt (discovery on your own lab only) |

Set `ANTHROPIC_API_KEY` for the `anthropic` provider.

## Plug in your stack

- **AI framework** — swap `AnthropicProvider` in `otagent/llm.py` for LangChain, a
  local model, whatever. It only has to return `{"action", "target", "reason"}`.
- **New read-only protocol module** — add a function in `otagent/recon.py` and
  register it in `otagent/agent.py`'s `_EXECUTORS`. Keep it read-only.

## Layout

```
main.py                 CLI entry point
otagent/agent.py        orchestration loop + approval gate + allow-list
otagent/llm.py          planner providers (echo offline, anthropic)
otagent/recon.py        read-only discovery & fingerprinting
otagent/siem_logger.py  JSON-lines + syslog logging
otagent/mitre_ics.py    ATT&CK for ICS technique map
```

---

## Responsible use

Run only against a lab you own and control. Active scanning can upset fragile
controllers, so scan when the process is not live. Do not point this at
production OT, or at any network you are not authorized to test.
