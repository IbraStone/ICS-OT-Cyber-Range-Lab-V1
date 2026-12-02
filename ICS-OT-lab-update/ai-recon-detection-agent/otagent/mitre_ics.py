"""
Minimal MITRE ATT&CK for ICS technique map.

Used to tag each agent action with the technique it corresponds to, so the
activity log reads the way a real ICS incident timeline would. This is a
small, hand-curated subset focused on discovery/collection techniques that a
recon agent legitimately exercises. Extend as your lab grows.

Reference: https://attack.mitre.org/matrices/ics/
"""

TECHNIQUES = {
    "T0846": {
        "name": "Remote System Discovery",
        "tactic": "Discovery",
        "note": "Enumerate hosts/devices reachable on the OT network.",
    },
    "T0842": {
        "name": "Network Sniffing",
        "tactic": "Collection / Discovery",
        "note": "Observe traffic to identify protocols and endpoints.",
    },
    "T0840": {
        "name": "Network Connection Enumeration",
        "tactic": "Discovery",
        "note": "Identify open ports/services on a controller.",
    },
    "T0888": {
        "name": "Remote System Information Discovery",
        "tactic": "Discovery",
        "note": "Read device identity/firmware/vendor info (read-only).",
    },
    "T0861": {
        "name": "Point & Tag Identification",
        "tactic": "Collection",
        "note": "Read process variables / register map to understand the process.",
    },
    # Techniques below are IMPACT/EXECUTION. The agent only *references* them
    # for reporting — it never executes them. Run these by hand in Kali.
    # The agent NEVER performs these. It only DETECTS them (see otagent/detect.py
    # and detection/ot_write_detection.rules): a Modbus/CIP write seen on the
    # wire raises an alert tagged with the technique below.
    "T0855": {
        "name": "Unauthorized Command Message",
        "tactic": "Impair Process Control",
        "note": "DETECT only. Modbus write function codes flagged, never sent.",
        "detect_only": True,
    },
    "T0831": {
        "name": "Manipulation of Control",
        "tactic": "Impact",
        "note": "DETECT only. CIP write services flagged, never sent.",
        "detect_only": True,
    },
}


def describe(technique_id: str) -> str:
    t = TECHNIQUES.get(technique_id)
    if not t:
        return f"{technique_id} (unknown technique)"
    return f"{technique_id} {t['name']} [{t['tactic']}]"


def is_detect_only(technique_id: str) -> bool:
    """True for techniques the agent only DETECTS, never performs."""
    return bool(TECHNIQUES.get(technique_id, {}).get("detect_only"))
