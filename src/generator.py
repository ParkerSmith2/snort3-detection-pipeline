#!/usr/bin/env python3
"""
generator.py  --  Track B traffic generator (the "GENERATE" stage).

Runs a sequence of reconnaissance / port-scan techniques against the target
host and records a ground-truth log of exactly what was launched and when.
Pair the resulting ground_truth.csv with Snort's alert log to build the
detection before/after comparison.

USAGE (must be run as root -- the stealth scans -sS/-sF/-sN/-sX/-sU need
raw-socket access; without sudo nmap silently downgrades them):
    sudo python3 generator.py

OUTPUT:
    ground_truth.csv  with columns: technique, target, start_time, end_time
    (written to the current working directory).
"""
import subprocess
import csv
import time
from datetime import datetime

# --- CONFIG ---------------------------------------------------------------
TARGET   = "192.168.56.101"   # <-- SET to the victim (Fedora) host-only IP: run `ip addr show enp0s8`
LOG_FILE = "ground_truth.csv"
PAUSE_SECONDS = 3             # gap between techniques so each alert is easy to attribute
# -------------------------------------------------------------------------


def run(cmd):
    """Print and execute one shell command (an nmap invocation)."""
    print(f"[*] {cmd}")
    subprocess.run(cmd, shell=True)


# Each technique maps to the nmap command that produces that kind of traffic.
TECHNIQUES = {
    "icmp_sweep":   lambda t: run(f"nmap -sn -PE --send-ip {t}"),   # force a real ICMP echo request
    "syn_scan":     lambda t: run(f"nmap -sS {t}"),                # half-open SYN scan
    "connect_scan": lambda t: run(f"nmap -sT {t}"),                # full TCP connect scan
    "fin_scan":     lambda t: run(f"nmap -sF {t}"),                # FIN flag only
    "null_scan":    lambda t: run(f"nmap -sN {t}"),                # no TCP flags set
    "xmas_scan":    lambda t: run(f"nmap -sX {t}"),                # FIN + PSH + URG
    "udp_scan":     lambda t: run(f"nmap -sU --top-ports 20 {t}"), # UDP port probes
    "version_scan": lambda t: run(f"nmap -sV {t}"),                # service/version detection
}


def log(technique, target, start, end):
    """Append one ground-truth row to LOG_FILE."""
    with open(LOG_FILE, "a", newline="") as f:
        csv.writer(f).writerow([technique, target, start, end])


def main():
    # Write the CSV header once (only if the file is new/empty).
    with open(LOG_FILE, "a", newline="") as f:
        if f.tell() == 0:
            csv.writer(f).writerow(["technique", "target", "start_time", "end_time"])

    for name, fn in TECHNIQUES.items():
        start = datetime.now().isoformat(timespec="seconds")
        fn(TARGET)
        end = datetime.now().isoformat(timespec="seconds")
        log(name, TARGET, start, end)
        time.sleep(PAUSE_SECONDS)

    print(f"[+] Done. Ground truth written to {LOG_FILE}")


if __name__ == "__main__":
    main()
