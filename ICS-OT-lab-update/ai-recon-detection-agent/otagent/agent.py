"""
The orchestration loop.

Flow each turn:
  1. Ask the LLM planner for the next READ-ONLY recon action.
  2. Show it to the operator and WAIT for approval (unless --auto-approve,
     which you should only use for discovery on your own lab).
  3. Execute via the recon module (observe only).
  4. Log the result to the SIEM sink with its ATT&CK for ICS tag.
  5. Feed the result back into context and repeat until 'done'.

The executor is an allow-list. If the planner ever returns an action that is
not a known read-only recon function, the agent refuses it and logs the
refusal. There is no code path from this loop to a write/impact action.
"""

from dataclasses import dataclass

from . import recon
from .siem_logger import SiemLogger

# Map planner action -> (callable, ATT&CK for ICS technique). READ-ONLY only.
_EXECUTORS = {
    "discover_hosts": (lambda cfg, target: recon.discover_hosts(target or cfg["lab_cidr"]), "T0846"),
    "scan_ot_ports":  (lambda cfg, target: recon.scan_ot_ports(target), "T0840"),
    "enip_identify":  (lambda cfg, target: recon.enip_identify(target or cfg.get("plc_ip", "")), "T0888"),
    "modbus_identify": (lambda cfg, target: recon.modbus_identify(target or cfg.get("plc_ip", "")), "T0888"),
}


@dataclass
class AgentConfig:
    lab_cidr: str
    plc_ip: str = ""
    target: str = ""          # explicit host for scan/identify steps
    max_steps: int = 8
    auto_approve: bool = False


def _approve(action: dict) -> bool:
    print("\n--- PROPOSED ACTION -------------------------------")
    print(f"  action : {action.get('action')}")
    print(f"  target : {action.get('target','(default)')}")
    print(f"  reason : {action.get('reason','')}")
    print("---------------------------------------------------")
    ans = input("Approve this read-only step? [y/N] ").strip().lower()
    return ans in ("y", "yes")


def run(provider, cfg: AgentConfig, logger: SiemLogger):
    context_lines = [
        f"Lab subnet: {cfg.lab_cidr}. Known PLC: {cfg.plc_ip or 'unknown'}.",
        "No actions taken yet. Choose the first recon step.",
    ]
    logger.event("start", "agent_start", target=cfg.lab_cidr, status="info",
                 detail={"max_steps": cfg.max_steps})

    discovered_hosts: list[str] = []

    for step in range(1, cfg.max_steps + 1):
        action = provider.next_action("\n".join(context_lines))
        name = action.get("action", "done")

        if name == "done":
            logger.event("end", "agent_done", status="info", detail={"steps": step - 1})
            print("\nAgent finished: planner signalled 'done'.")
            return

        if name not in _EXECUTORS:
            logger.event("refusal", "unknown_or_disallowed_action", target=name,
                         status="refused", detail={"action": action})
            print(f"\nRefused: '{name}' is not an allow-listed read-only action. Skipping.")
            context_lines.append(f"[{name}] REFUSED (not allow-listed). Pick another.")
            continue

        # Resolve the effective target. Precedence for scan/identify steps:
        #   planner-supplied target > --target flag > first discovered host > --plc-ip
        target = action.get("target", "")
        if not target and name in ("scan_ot_ports", "enip_identify", "modbus_identify"):
            target = cfg.target or (discovered_hosts[0] if discovered_hosts else cfg.plc_ip)
        action = {**action, "target": target}

        if not cfg.auto_approve and not _approve(action):
            logger.event("skipped", name, target=target, status="skipped")
            context_lines.append(f"[{name}] operator skipped this step.")
            continue

        fn, technique = _EXECUTORS[name]
        result = fn(cfg.__dict__, target)

        # Remember discovered hosts so later steps can chain off them.
        if name == "discover_hosts" and result.ok:
            discovered_hosts = result.data.get("hosts", [])

        logger.event("recon", name, target=target or cfg.lab_cidr,
                     technique=technique,
                     status="ok" if result.ok else "error",
                     detail={"summary": result.summary, "data": result.data})
        print(f"  -> {result.summary}")
        context_lines.append(f"[{name}] {result.summary} :: {result.data}")

    logger.event("end", "agent_max_steps", status="info", detail={"steps": cfg.max_steps})
    print("\nAgent stopped: reached max_steps.")
