#!/usr/bin/env python3
"""
Entry point for the OT recon agent.

Example (offline dry run, no real scanning, just exercises the loop + logging):
    python3 main.py --provider echo --auto-approve --max-steps 4

Example (real recon on YOUR lab, approving each step):
    python3 main.py --provider anthropic \
        --lab-cidr 10.10.10.0/24 --plc-ip 10.10.10.20 \
        --siem-host 10.10.10.50

Only run this against the lab you own.
"""

import argparse

from otagent.agent import AgentConfig, run
from otagent.llm import get_provider
from otagent.siem_logger import SiemLogger
from otagent import detect


def main():
    p = argparse.ArgumentParser(description="Read-only OT reconnaissance + write-detection agent")
    p.add_argument("--provider", default="echo", choices=["echo", "anthropic"])
    p.add_argument("--lab-cidr", default="10.10.10.0/24",
                   help="subnet of YOUR OT lab to enumerate")
    p.add_argument("--target", default="",
                   help="specific host for the port-scan / identify steps "
                        "(e.g. your engineering workstation or PLC)")
    p.add_argument("--plc-ip", default="", help="PLC IP, if known (Modbus read step)")
    p.add_argument("--siem-host", default=None, help="OT_SIEM syslog host (UDP 514)")
    p.add_argument("--siem-port", type=int, default=514)
    p.add_argument("--log", default="logs/agent_activity.jsonl")
    p.add_argument("--max-steps", type=int, default=8)
    p.add_argument("--auto-approve", action="store_true",
                   help="skip the approval prompt (discovery on your own lab only)")
    p.add_argument("--detect-pcap", default=None, metavar="FILE",
                   help="DEFENSIVE mode: scan a capture for Modbus/CIP writes and "
                        "raise ATT&CK-for-ICS alerts (no recon, no network traffic)")
    args = p.parse_args()

    logger = SiemLogger(args.log, syslog_host=args.siem_host, syslog_port=args.siem_port)

    # ---- Defensive mode: detect write attempts in a capture ----
    if args.detect_pcap:
        print("=" * 55)
        print(" OT Write Detection — DEFENSIVE. Reads a capture only.")
        print("=" * 55)
        alerts = detect.scan_pcap(args.detect_pcap)
        if not alerts:
            print("No controller writes detected in", args.detect_pcap)
        for a in alerts:
            print(f"  ALERT [{a.technique} {a.technique_name}] {a.summary}")
            logger.event("detection", "controller_write_attempt",
                         target=a.dst, technique=a.technique, status="alert",
                         detail={"protocol": a.protocol, "src": a.src,
                                 "summary": a.summary, **a.detail})
        print(f"\n{len(alerts)} write alert(s). Activity log: {args.log}")
        return

    # ---- Recon mode (read-only) ----
    print("=" * 55)
    print(" OT Recon Agent — READ-ONLY. Lab use only.")
    print(" Exploitation is run by a human in Kali, not here.")
    print("=" * 55)

    cfg = AgentConfig(lab_cidr=args.lab_cidr, plc_ip=args.plc_ip,
                      target=args.target,
                      max_steps=args.max_steps, auto_approve=args.auto_approve)
    provider = get_provider(args.provider)
    run(provider, cfg, logger)
    print(f"\nActivity log: {args.log}")


if __name__ == "__main__":
    main()
