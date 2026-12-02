# OT Write Detection (blue-team)

Detection content that catches attempts to **write** to a controller, the
"impact" half of an OT attack. It pairs with the read-only recon agent: recon
finds the exposure, this proves your lab would see the attack.

Everything here only **observes**. It sends nothing to any controller.

## What it catches

| Attack on the wire | Mapped to |
|---|---|
| Modbus/TCP write function codes 5, 6, 15, 16, 22, 23 | **T0855** Unauthorized Command Message |
| EtherNet/IP CIP write services (Set_Attribute_Single 0x10, Write Tag 0x4D, Write Tag Fragmented 0x53) | **T0831** Manipulation of Control |

Reads (Modbus FC 1–4, CIP Read Tag 0x4C) are **not** flagged, so normal
polling from your SCADA/HMI won't drown you in alerts.

## Two ways to run it

### 1. Suricata / Snort rules (for OT_SIEM)
`ot_write_detection.rules` drops straight into an IDS watching a SPAN/mirror of
the OT segment (or the Kali tap).

```bash
# copy the rules in and point Suricata at your mirror interface
sudo cp ot_write_detection.rules /etc/suricata/rules/
#   suricata.yaml:  rule-files: [ ot_write_detection.rules ]
#   vars.address-groups:  OT_ASSETS: "[192.168.169.70,192.168.169.71]"
sudo suricata -c /etc/suricata/suricata.yaml -i <mirror_iface>
```

Alerts land in `eve.json` / `fast.log` with the ATT&CK technique in the message,
ready for OT_SIEM to pick up. The raw-content rules work on any Suricata/Snort;
the commented app-layer versions are cleaner if your build has the Modbus /
EtherNet-IP parsers enabled.

### 2. The agent's offline detector (for a capture)
Capture the traffic, then scan it, no IDS required:

```bash
# capture while you run your own test on your own gear
sudo tcpdump -i <iface> -w otcap.pcap 'tcp port 502 or tcp port 44818'

# scan the capture — raises alerts, logs them to the SIEM, read-only
python3 main.py --detect-pcap otcap.pcap --siem-host 192.168.x.50
```

Each detected write is written to the activity log as a `detection` event
tagged with its ATT&CK technique, next to the agent's recon, so your timeline
shows the whole story in one place.

## Generating the test traffic

To exercise the detection you need a write to fire. That write you perform
yourself, against your own controller, with your own tools (the project does
not include attack tooling). The detector and rules handle the catch.

## Scope

Heuristics, not a full protocol stack: the Modbus rules key on the function-code
offset; the CIP rules match the write service inside ENIP SendRRData, and the
offline detector walks the CPF items best-effort. Tune `OT_ASSETS` to your
controllers and validate against your own captures. Use only on a network you
own and are authorized to monitor.
