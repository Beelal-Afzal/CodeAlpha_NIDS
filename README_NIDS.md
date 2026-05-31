# Network Intrusion Detection System (NIDS)
### CodeAlpha Cybersecurity Internship — Task 4
**Author:** Bilal | National Textile University, Multan

---

## Overview
A Python-based Network Intrusion Detection System that monitors live network traffic and detects suspicious or malicious activity using a rule-based detection engine. All alerts are logged to a file and a summary dashboard is displayed at the end.

---

## Features

| Feature | Description |
|---------|-------------|
| **SYN Flood Detection** | Detects TCP SYN flood attacks (CRITICAL alert) |
| **Port Scan Detection** | Detects when one IP probes multiple ports rapidly |
| **ICMP Flood Detection** | Detects ping flood / ICMP DoS attempts |
| **NULL / XMAS Scan Detection** | Identifies stealthy Nmap scan techniques |
| **Suspicious Port Monitoring** | Flags access to ports like 4444, 3389, 445, 23 etc. |
| **Response Mechanism** | Simulates `iptables` blocking for HIGH/CRITICAL threats |
| **Alert Logging** | All alerts saved to `intrusion_log.txt` |
| **Dashboard** | ASCII summary of attacks detected after capture |

---

## Detection Rules

| Rule | Threshold | Severity |
|------|-----------|----------|
| SYN Flood | 20 SYN packets from same IP in 5s | CRITICAL |
| Port Scan | 10 unique ports from same IP in 5s | HIGH |
| ICMP Flood | 15 ICMP packets from same IP in 5s | HIGH |
| NULL Scan | TCP packet with no flags set | MEDIUM |
| XMAS Scan | TCP FIN+PSH+URG flags set | MEDIUM |
| Suspicious Port | Access to known attack ports | MEDIUM |

---

## Requirements
- Python 3.6+
- Linux OS (uses `AF_PACKET` raw sockets)
- Root / sudo privileges

No external libraries required — uses Python standard library only.

---

## How to Run

```bash
sudo python3 nids.py
```

Stop with `Ctrl+C` — a summary dashboard will be printed and alerts saved to `intrusion_log.txt`.

---

## Sample Output

```
══════════════════════════════════════════════════════════════
   CODEALPHA — NETWORK INTRUSION DETECTION SYSTEM
   Started : 2026-05-31 14:22:10
══════════════════════════════════════════════════════════════

  [*] Listening for packets...

[2026-05-31 14:22:15] [MEDIUM] SUSPICIOUS PORT ACCESS | SRC: 192.168.1.45 | Port 4444 — Metasploit default listener
[2026-05-31 14:22:18] [HIGH] PORT SCAN DETECTED | SRC: 192.168.1.45 | 12 unique ports probed
  [RESPONSE] Would execute: iptables -A INPUT -s 192.168.1.45 -j DROP  (Port Scan)
[2026-05-31 14:22:21] [CRITICAL] SYN FLOOD DETECTED | SRC: 10.0.0.7 | 23 SYN packets in 5s
  [RESPONSE] Would execute: iptables -A INPUT -s 10.0.0.7 -j DROP  (SYN FLOOD DETECTED)
```

---

## File Structure

```
CodeAlpha_NIDS/
├── nids.py             ← Main NIDS program
├── intrusion_log.txt   ← Auto-generated alert log
└── README.md
```
