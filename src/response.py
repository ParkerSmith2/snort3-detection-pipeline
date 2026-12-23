#!/usr/bin/env python3
"""
response.py  --  Track B response stage (the "RESPOND" stage).

Reads Snort's alert log, records every detection as an incident, and blocks
the attacking source IP by inserting an iptables DROP rule. A whitelist
protects loopback and this sensor's own IP so the responder never blocks
itself.

WORKFLOW (because Snort buffers its alert file, run the attack, stop Snort to
flush the file, THEN run this script over the finished log):
    sudo python3 response.py --dry-run   # parse + log only, no firewall change
    sudo python3 response.py             # parse, log, and block attacker IPs

Must be run as root: it reads the root-owned alert file and calls iptables.

OUTPUT:
    incidents.log           audit trail of every run and every block
    iptables INPUT rules    one DROP rule per detected attacker IP
"""
import re
import subprocess
import os
import sys
from datetime import datetime

# --- CONFIG ---------------------------------------------------------------
ALERT_FILE   = "/home/parker-smith/snort_logs/alert_fast.txt"  # <-- match your Snort -l path + alert_fast file
INCIDENT_LOG = "/home/parker-smith/incidents.log"              # <-- match your sensor's home directory
DRY_RUN      = "--dry-run" in sys.argv

# Never block these: loopback + THIS Ubuntu sensor's own IP.
# <-- SET the second entry to this sensor's host-only IP (`ip addr show enp0s8`).
#     Do NOT put the attacker / Fedora IP here, or it will never be blocked.
WHITELIST = {"127.0.0.1", "192.168.56.102"}
# -------------------------------------------------------------------------

# Snort alert_fast line ends with: ... {PROTO} <src>[:port] -> <dst>[:port]
SRC_RE = re.compile(r'\}\s+(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\s+->')
MSG_RE = re.compile(r'"([^"]+)"')   # the rule message is the first quoted string
blocked = set()


def log_incident(text):
    """Print and append a timestamped line to the incident log."""
    line = f"{datetime.now().isoformat(timespec='seconds')} {text}"
    print(line, flush=True)
    with open(INCIDENT_LOG, "a") as f:
        f.write(line + "\n")


def block_ip(ip, msg):
    """Insert an iptables DROP for the attacker IP (unless whitelisted/already done)."""
    if ip in WHITELIST:
        return                      # protected address, ignore
    if ip in blocked:
        return                      # already handled this attacker
    blocked.add(ip)
    cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if DRY_RUN:
        log_incident(f"DRY-RUN would block {ip}  ::  {msg}")
    else:
        subprocess.run(cmd, check=False)
        log_incident(f"BLOCKED {ip}  ::  triggered by: {msg}")


def process_file(path):
    """Read every alert line once and act on each detected source IP."""
    if not os.path.exists(path):
        log_incident(f"no alert file at {path} (did Snort run and flush?)")
        return
    with open(path, "r") as f:
        for line in f:
            src, msg = SRC_RE.search(line), MSG_RE.search(line)
            if src:
                block_ip(src.group(1), msg.group(1) if msg else "unknown rule")


def main():
    log_incident(f"responder started (dry_run={DRY_RUN}) reading {ALERT_FILE}")
    process_file(ALERT_FILE)
    log_incident("responder done")


if __name__ == "__main__":
    main()
