# CYB 334 Final Project — Track B: Non-Agentic Network Security Pipeline

A scripted (non-AI) **generate → detect → respond** pipeline:

- **Generate** — `src/generator.py` runs 8 nmap/ICMP recon techniques against a target and logs ground truth.
- **Detect** — Snort 3 with the custom rules in `src/local.rules` alerts on each technique.
- **Respond** — `src/response.py` parses Snort's alerts, logs each incident, and blocks the attacker with `iptables`.

## Contents

```
README.md              <- this file (setup + run instructions)
DETECTION_RESULTS.md   <- before/after detection comparison + metrics
src/
  generator.py         <- traffic generator (GENERATE)
  response.py          <- alert parser + iptables responder (RESPOND)
  local.rules          <- 6 custom Snort 3 rules (DETECT)
```
> A grader who prefers "runs out of the box" can instead import the exported VM appliance
> (`sensor-ubuntu.ova`, submitted alongside this folder) and skip Sections 3–4.

---

## 1. Topology

Two VirtualBox VMs on one **Host-Only** network (`192.168.56.0/24`):

| VM | Role | Example IP |
|----|------|-----------|
| **Ubuntu** (sensor) | Snort 3 + response.py + iptables + nmap generator | 192.168.56.102 |
| **Fedora** (target) | Victim host / attacker for the response demo | 192.168.56.101 |

> The IPs are **examples** — VirtualBox assigns them by DHCP. Read your actual IPs with
> `ip addr show enp0s8` and set them in the two scripts (Section 4). They only need to match
> what you put in `generator.py` and `response.py`.
>
> **Architecture note:** built and tested on an **ARM64** host, so the VMs use ARM64 Linux
> images. On an x86-64 host use the x86-64 images of the same distros — all commands are
> identical. Snort is built from source, so it is architecture-independent.

---

## 2. VirtualBox network (both VMs, powered off)

*Settings → Network*:
- **Adapter 1 = Host-only Adapter** (`vboxnet0`) → *Advanced → Promiscuous Mode = Allow All*
  (required so Snort can sniff the scans).
- **Adapter 2 = NAT** (gives the VMs internet to install packages).

Boot both VMs, then on **each** find its host-only IP:
```bash
ip addr show enp0s8
```
Note Fedora's IP and Ubuntu's IP. Verify they can reach each other:
```bash
# On Ubuntu (use Fedora's IP):
ping -c 3 192.168.56.101
# On Fedora (use Ubuntu's IP):
ping -c 3 192.168.56.102
```
If pings fail, see **Troubleshooting (A)**.

---

## 3. Target + sensor setup

### 3a. Fedora (target)
The target needs a few open services and **no firewall** so scans can see it:
```bash
sudo systemctl disable --now firewalld
sudo dnf install -y httpd vsftpd openssh-server
sudo systemctl enable --now httpd vsftpd sshd
```
> If firewalld is left on, nmap reports "Host seems down" and skips every scan — the most
> common setup failure. See **Troubleshooting (B)**.

### 3b. Ubuntu (sensor) — install Snort 3 from source
```bash
# dependencies + tools
sudo apt-get update
sudo apt-get install -y build-essential cmake git libpcap-dev libpcre2-dev \
  libdumbnet-dev bison flex zlib1g-dev pkg-config libhwloc-dev liblzma-dev \
  libssl-dev libluajit-5.1-dev libunwind-dev libfl-dev autoconf libtool \
  nmap iptables

# libdaq (Snort 3's data-acquisition library)
cd ~ && git clone https://github.com/snort3/libdaq.git
cd libdaq && ./bootstrap && ./configure && make -j"$(nproc)" && sudo make install

# Snort 3 itself
cd ~ && git clone https://github.com/snort3/snort3.git
cd snort3 && ./configure_cmake.sh --prefix=/usr/local
cd build && make -j"$(nproc)" && sudo make install && sudo ldconfig

snort -V   # verify: prints Snort++ 3.x
```
After install, the config lives at **`/usr/local/etc/snort/snort.lua`** (used in the run commands).

---

## 4. Install the project files + set the two IPs

Copy the three files from `src/` into the Ubuntu sensor user's home directory (`~`).
Then set the IPs you found in Section 2:

- `generator.py` → set `TARGET` to the **Fedora (victim)** IP.
- `response.py`  → set the sensor entry in `WHITELIST` to the **Ubuntu (sensor)** IP,
  and set `ALERT_FILE` / `INCIDENT_LOG` to the correct home directory if your username
  is not `parker-smith`.

Both files have a clearly-labeled `# <-- SET ...` comment on the line to change.

Validate before running:
```bash
sudo snort -c /usr/local/etc/snort/snort.lua -R ~/local.rules --warn-all -T   # "successfully validated"
python3 -m py_compile ~/response.py && echo "response.py OK"
mkdir -p ~/snort_logs
```

---

## 5. Run the pipeline

> Snort **buffers** its alert file — alerts appear only after Snort is stopped (Ctrl+C) or the
> buffer fills. So the workflow is: run the attack, stop Snort to flush, then read/respond.
> The `--lua "alert_fast = { file = true }"` flag is **required** or alerts go to the screen,
> not the file. See **Troubleshooting (C)/(D)**.

### 5a. DETECTION demo (fills the results table)

**Ubuntu T1 — start Snort (fresh file):**
```bash
rm -f ~/snort_logs/alert_fast.txt
sudo snort -c /usr/local/etc/snort/snort.lua -R ~/local.rules -i enp0s8 \
     -A alert_fast -l ~/snort_logs -k none --lua "alert_fast = { file = true }"
# wait for: "Commencing packet processing"
```
**Ubuntu T2 — run all techniques (or one at a time):**
```bash
sudo python3 ~/generator.py
```
**Ubuntu T1 — Ctrl+C** to flush, then read alerts by rule:
```bash
sudo grep -oP '"LAB [^"]+"' ~/snort_logs/alert_fast.txt | sort | uniq -c
```

### 5b. RESPONSE demo (automatic blocking)

**Ubuntu T1** — start Snort again (same command, fresh file).
**Fedora** — attack the sensor:
```bash
ping -c 3 192.168.56.102
```
**Ubuntu T1 — Ctrl+C** (flushes the file).
**Ubuntu T2 — run the responder:**
```bash
sudo python3 ~/response.py --dry-run     # prints: DRY-RUN would block <fedora ip>
sudo python3 ~/response.py               # prints: BLOCKED <fedora ip>
```
**Verify + before/after proof:**
```bash
sudo iptables -L INPUT -n -v --line-numbers   # DROP rule for the attacker IP
cat ~/incidents.log                            # audit trail
```
From **Fedora**, ping again → **100% packet loss** (blocked).

### 5c. Cleanup
```bash
sudo iptables -D INPUT -s 192.168.56.101 -j DROP   # use the attacker's actual IP
```

---

## 6. Troubleshooting

**A. VMs can't ping / scans say "Host seems down".**
Host-Only Promiscuous Mode must be *Allow All*; confirm IPs with `ip addr show enp0s8`;
use the host-only interface (`enp0s8`), not NAT.

**B. nmap says "Host seems down" though pings work.** Fedora's firewall came back on —
re-run `sudo systemctl disable --now firewalld`.

**C. Snort exits: "can't open local.rules".** You're in a root shell (`su -`), so `~` = `/root`.
`exit` to your normal user, or use the full path: `-R /home/<user>/local.rules`.

**D. Alert file empty / responder sees nothing.** Snort buffers alerts; stop Snort (Ctrl+C)
before reading. The `--lua "alert_fast = { file = true }"` flag is required.

**E. `grep: Permission denied` on alert_fast.txt.** Snort runs under sudo, so the file is
root-owned — read it with `sudo grep ...`.

**F. `snort -V` not found after build.** Run `sudo ldconfig`; confirm `/usr/local/bin` is on `PATH`.
