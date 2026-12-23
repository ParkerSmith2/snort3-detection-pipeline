# Track B — Detection Results & Before/After Comparison

## 1. Method

Each attack technique was tested in isolation so every alert could be attributed to exactly one
scan. For each run: clear Snort's alert file, start Snort on the host-only interface (`enp0s8`)
with the custom rule set, fire a single technique, stop Snort to flush the alert log, then count
alerts by rule:

```bash
sudo grep -oP '"LAB [^"]+"' ~/snort_logs/alert_fast.txt | sort | uniq -c
```

`generator.py` independently records `ground_truth.csv` (every technique with start/end times) to
compare what was launched against what Snort saw.

## 2. Detection Results (after tuning)

Target = Fedora `192.168.56.101`; sensor = Ubuntu `192.168.56.102` running Snort 3.

| # | Technique | nmap command | Detected | Rule that fired (SID) |
|---|-----------|--------------|:---:|-----------------------|
| 1 | ICMP sweep   | `nmap -sn -PE --send-ip` | Yes | LAB ICMP echo request (1000001) |
| 2 | SYN scan     | `nmap -sS`               | Yes | LAB SYN scan / rapid SYNs (1000005) | 
| 3 | Connect scan | `nmap -sT`               | Yes | LAB SYN scan / rapid SYNs (1000005) |
| 4 | FIN scan     | `nmap -sF`               | Yes | LAB FIN scan (1000002) | 
| 5 | NULL scan    | `nmap -sN`               | Yes | LAB NULL scan (1000003) |
| 6 | XMAS scan    | `nmap -sX`               | Yes | LAB XMAS scan (1000004) |
| 7 | UDP scan     | `nmap -sU --top-ports 20`| Yes | LAB UDP scan / rapid UDP probes (1000006) | 
| 8 | Version scan | `nmap -sV`               | Yes | LAB SYN scan / rapid SYNs (1000005) | 

**Detection rate: 8 / 8 techniques (100%).**


SYN, Connect, and Version scans are all caught by the **same** rule (1000005): they differ in
intent but share a packet-level signature — a rapid burst of SYNs during port discovery. One
well-designed rule generalizes across multiple scan variants.

## 3. Before/After Comparison (how the rules were tuned)

The first rule set had two real gaps. Testing exposed them; tuning closed them:

| Technique | Before (initial rules) | Problem | After (tuned) | Result |
|-----------|------------------------|---------|---------------|--------|
| **ICMP sweep** | `itype:8` rule + generator used plain `nmap -sn` | On a local subnet `nmap -sn` uses **ARP**, so no ICMP echo was ever sent — the rule never fired. **MISSED.** | Generator changed to `nmap -sn -PE --send-ip` to force a real ICMP echo (rule bumped to rev 2) | **Detected** |
| **SYN scan** | `flags:S` with no rate condition | Alerted on **every** SYN, including normal connections — constant false positives. | Added `detection_filter: track by_src, count 20, seconds 5` | **Detected**; single connections no longer alert |
| **UDP scan** | `udp` with no rate condition | Any UDP packet alerted. | Added `detection_filter: track by_src, count 10, seconds 5` | **Detected** only on probe bursts |

FIN, NULL, and XMAS worked on the first attempt — their flag combinations (`F`, `0`, `FPU`) never
occur in legitimate traffic, so no rate tuning was needed.

**Summary:** The initial rule set missed the ICMP sweep entirely and produced false positives on
SYN/UDP traffic. After tuning (forcing real ICMP, adding rate-based `detection_filter` thresholds),
all eight techniques are detected, and isolated SYN or UDP packets no longer trigger alerts.

## 4. Known Limitations (what this rule set would still miss)

- **Slow scans** (`nmap -T0`/`-T1` or `--scan-delay`) stay under the 20-in-5s / 10-in-5s
  thresholds and would evade the SYN/UDP rules — the inherent trade-off of rate-based detection.
- **Fragmented packets** (`nmap -f`) could evade flag-based rules without reassembly.
- **Distributed sources** — `track by_src` counts per source IP, so a scan spread across many
  source addresses, each under threshold, would slip past the rate rules.
- **Normal pings**: the ICMP rule has no rate limit, so any echo request raises an alert, and
  `response.py` would block its source. A rate threshold would reduce this.

## 5. Response Stage (Scripted reaction)

`response.py` parses the alert log, records an incident, and inserts an `iptables` DROP for the
attacker (whitelisting the sensor and loopback). Demonstrated end to end:

1. **Before:** attacker pings the sensor — succeeds (0% loss), Snort raises `LAB ICMP echo request`.
2. **Respond:** `response.py` logs `BLOCKED <attacker>` and inserts `DROP all -- <attacker>`
   (confirmed with `iptables -L INPUT -n -v`).
3. **After:** attacker pings again — **100% packet loss.** Detected traffic is now blocked.

## 6. Metrics

| Metric | Value |
|--------|-------|
| Techniques tested | 8 |
| Techniques detected | 8 (100% detection rate) |
| Custom rules written | 6 (4 TCP, 1 UDP, 1 ICMP) |
| Rules needing tuning to close a gap | 3 (ICMP generator fix, SYN + UDP thresholds) |
| Time to detect | Not measured; alerts were reviewed after stopping Snort to flush its log |
| Response action | `response.py` adds an `iptables` DROP rule and logs the incident (run after Snort stops) |
| Attacker reachability after response | 0% (fully blocked) |
