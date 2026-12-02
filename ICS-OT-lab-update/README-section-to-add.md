<!-- Paste this section into your main repo README.md -->

## AI-Assisted Recon & Detection Agent

An LLM-planned, approval-gated agent that performs **read-only** reconnaissance
of the OT network, pivots through the dual-homed engineering workstation to
cross the lab's segmentation, and fingerprints live controllers (Schneider M221
over Modbus, Allen-Bradley 1794-AENTR over EtherNet/IP). Every action is logged
to OT_SIEM and mapped to MITRE ATT&CK for ICS.

The "impact" techniques are **detected, never performed**: companion Suricata
rules and an offline detector flag Modbus/CIP writes (ATT&CK T0855 / T0831).

See [`ai-recon-detection-agent/`](ai-recon-detection-agent/) and its
[LAB.md](ai-recon-detection-agent/LAB.md) for the full writeup.
