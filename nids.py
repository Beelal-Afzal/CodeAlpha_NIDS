"""
Network Intrusion Detection System (NIDS) — CodeAlpha Cybersecurity Internship
Task 4: Detect suspicious/malicious network activity with rules, alerts & dashboard
Author: Bilal | National Textile University, Multan

Features:
  - Rule-based detection engine (Port Scan, SYN Flood, ICMP Flood, suspicious ports)
  - Real-time alerts with severity levels (LOW / MEDIUM / HIGH / CRITICAL)
  - Response mechanisms (auto-block IP simulation, alert logging)
  - Attack statistics dashboard printed at the end
  - Saves all alerts to intrusion_log.txt
"""

import socket
import struct
import datetime
import collections
import time
import sys
import os

# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
MAX_PACKETS         = 100          # 0 = unlimited
LOG_FILE            = "intrusion_log.txt"

# Thresholds
PORT_SCAN_THRESHOLD  = 10          # unique ports from same IP within time window
SYN_FLOOD_THRESHOLD  = 20          # SYN packets from same IP within time window
ICMP_FLOOD_THRESHOLD = 15          # ICMP packets from same IP within time window
TIME_WINDOW          = 5           # seconds for threshold tracking

# Suspicious / well-known attack ports
SUSPICIOUS_PORTS = {
    22:    "SSH Brute-force target",
    23:    "Telnet (cleartext protocol)",
    445:   "SMB (EternalBlue / ransomware)",
    1433:  "MSSQL",
    3306:  "MySQL",
    3389:  "RDP (Remote Desktop)",
    4444:  "Metasploit default listener",
    5900:  "VNC",
    6667:  "IRC (botnet C2 common port)",
    8080:  "HTTP Proxy / web shell",
}

# ─────────────────────────────────────────────────────────────────────────────
# COLOUR CODES (terminal)
# ─────────────────────────────────────────────────────────────────────────────
class C:
    RED    = '\033[91m'
    YELLOW = '\033[93m'
    CYAN   = '\033[96m'
    GREEN  = '\033[92m'
    BOLD   = '\033[1m'
    RESET  = '\033[0m'

def colored(text, color):
    return f"{color}{text}{C.RESET}"

# ─────────────────────────────────────────────────────────────────────────────
# ALERT SYSTEM
# ─────────────────────────────────────────────────────────────────────────────
SEVERITY_COLOR = {
    'LOW':      C.CYAN,
    'MEDIUM':   C.YELLOW,
    'HIGH':     C.RED,
    'CRITICAL': C.RED + C.BOLD,
}

alert_log = []   # in-memory log

def fire_alert(severity, attack_type, src_ip, detail=""):
    ts   = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    color = SEVERITY_COLOR.get(severity, C.RESET)
    line  = (
        f"[{ts}] [{colored(severity, color)}] "
        f"{colored(attack_type, C.BOLD)} | "
        f"SRC: {src_ip}"
    )
    if detail:
        line += f" | {detail}"
    print(line)

    # Save to log file
    plain = f"[{ts}] [{severity}] {attack_type} | SRC: {src_ip}"
    if detail:
        plain += f" | {detail}"
    alert_log.append(plain)
    with open(LOG_FILE, 'a') as f:
        f.write(plain + '\n')

    # ── Response mechanism ────────────────────────────────────
    if severity in ('HIGH', 'CRITICAL'):
        simulate_block(src_ip, attack_type)

def simulate_block(ip, reason):
    """Simulate blocking an IP (prints the iptables command that would be run)."""
    print(colored(
        f"  [RESPONSE] Would execute: iptables -A INPUT -s {ip} -j DROP  ({reason})",
        C.RED
    ))
    # In a real deployment, uncomment:
    # os.system(f"iptables -A INPUT -s {ip} -j DROP")

# ─────────────────────────────────────────────────────────────────────────────
# PACKET PARSERS  (pure stdlib — no scapy needed)
# ─────────────────────────────────────────────────────────────────────────────
def parse_ipv4(raw):
    ihl = (raw[0] & 0x0F) * 4
    proto = raw[9]
    src   = socket.inet_ntoa(raw[12:16])
    dst   = socket.inet_ntoa(raw[16:20])
    return proto, src, dst, raw[ihl:]

def parse_tcp(raw):
    src_port, dst_port = struct.unpack('!HH', raw[:4])
    flags_byte = raw[13]
    flags = {
        'FIN': bool(flags_byte & 0x01),
        'SYN': bool(flags_byte & 0x02),
        'RST': bool(flags_byte & 0x04),
        'PSH': bool(flags_byte & 0x08),
        'ACK': bool(flags_byte & 0x10),
        'URG': bool(flags_byte & 0x20),
    }
    return src_port, dst_port, flags

def parse_udp(raw):
    src_port, dst_port = struct.unpack('!HH', raw[:4])
    return src_port, dst_port

# ─────────────────────────────────────────────────────────────────────────────
# DETECTION ENGINE
# ─────────────────────────────────────────────────────────────────────────────
class DetectionEngine:
    def __init__(self):
        # {ip: deque of timestamps}
        self.syn_tracker  = collections.defaultdict(collections.deque)
        self.icmp_tracker = collections.defaultdict(collections.deque)
        # {ip: set of ports contacted}
        self.port_tracker = collections.defaultdict(set)
        self.port_time    = collections.defaultdict(float)

        self.stats = collections.Counter()   # attack type counts
        self.blocked_ips = set()

    def _prune(self, dq, now):
        """Remove timestamps older than the time window."""
        while dq and (now - dq[0]) > TIME_WINDOW:
            dq.popleft()

    # ── Rule 1: SYN Flood ─────────────────────────────────────
    def check_syn_flood(self, src_ip):
        now = time.time()
        dq  = self.syn_tracker[src_ip]
        dq.append(now)
        self._prune(dq, now)
        if len(dq) >= SYN_FLOOD_THRESHOLD:
            self.stats['SYN Flood'] += 1
            fire_alert('CRITICAL', 'SYN FLOOD DETECTED', src_ip,
                       f"{len(dq)} SYN packets in {TIME_WINDOW}s")
            dq.clear()   # reset after alert

    # ── Rule 2: Port Scan ─────────────────────────────────────
    def check_port_scan(self, src_ip, dst_port):
        now = time.time()
        # Reset port set if time window expired
        if now - self.port_time.get(src_ip, 0) > TIME_WINDOW:
            self.port_tracker[src_ip].clear()
        self.port_tracker[src_ip].add(dst_port)
        self.port_time[src_ip] = now

        if len(self.port_tracker[src_ip]) >= PORT_SCAN_THRESHOLD:
            self.stats['Port Scan'] += 1
            fire_alert('HIGH', 'PORT SCAN DETECTED', src_ip,
                       f"{len(self.port_tracker[src_ip])} unique ports probed")
            self.port_tracker[src_ip].clear()

    # ── Rule 3: ICMP Flood ────────────────────────────────────
    def check_icmp_flood(self, src_ip):
        now = time.time()
        dq  = self.icmp_tracker[src_ip]
        dq.append(now)
        self._prune(dq, now)
        if len(dq) >= ICMP_FLOOD_THRESHOLD:
            self.stats['ICMP Flood'] += 1
            fire_alert('HIGH', 'ICMP FLOOD DETECTED', src_ip,
                       f"{len(dq)} ICMP packets in {TIME_WINDOW}s")
            dq.clear()

    # ── Rule 4: Suspicious Port Access ───────────────────────
    def check_suspicious_port(self, src_ip, dst_port):
        if dst_port in SUSPICIOUS_PORTS:
            self.stats['Suspicious Port'] += 1
            fire_alert('MEDIUM', 'SUSPICIOUS PORT ACCESS', src_ip,
                       f"Port {dst_port} — {SUSPICIOUS_PORTS[dst_port]}")

    # ── Rule 5: NULL / XMAS Scan ─────────────────────────────
    def check_null_xmas(self, src_ip, flags):
        active = [f for f, v in flags.items() if v]
        if not active:
            self.stats['NULL Scan'] += 1
            fire_alert('MEDIUM', 'NULL SCAN (no flags set)', src_ip)
        elif flags.get('FIN') and flags.get('PSH') and flags.get('URG'):
            self.stats['XMAS Scan'] += 1
            fire_alert('MEDIUM', 'XMAS SCAN (FIN+PSH+URG)', src_ip)

    # ── Main analysis entry point ─────────────────────────────
    def analyze(self, raw_ip):
        try:
            proto, src_ip, dst_ip, payload = parse_ipv4(raw_ip)
        except Exception:
            return

        if src_ip in self.blocked_ips:
            return   # silently drop already-blocked IPs

        # TCP
        if proto == 6 and len(payload) >= 14:
            src_port, dst_port, flags = parse_tcp(payload)
            if flags['SYN'] and not flags['ACK']:
                self.check_syn_flood(src_ip)
            self.check_port_scan(src_ip, dst_port)
            self.check_suspicious_port(src_ip, dst_port)
            self.check_null_xmas(src_ip, flags)

        # UDP
        elif proto == 17 and len(payload) >= 4:
            src_port, dst_port = parse_udp(payload)
            self.check_suspicious_port(src_ip, dst_port)

        # ICMP
        elif proto == 1:
            self.check_icmp_flood(src_ip)

# ─────────────────────────────────────────────────────────────────────────────
# ASCII DASHBOARD
# ─────────────────────────────────────────────────────────────────────────────
def show_dashboard(engine, packet_count):
    print("\n")
    print(colored("═" * 60, C.BOLD))
    print(colored("   NIDS — INTRUSION DETECTION SUMMARY DASHBOARD", C.BOLD))
    print(colored("═" * 60, C.BOLD))
    print(f"  Total Packets Analysed : {packet_count}")
    print(f"  Total Alerts Fired     : {len(alert_log)}")
    print(f"  Log saved to           : {LOG_FILE}")
    print()

    if engine.stats:
        print(colored("  ATTACK TYPE BREAKDOWN:", C.BOLD))
        total_attacks = sum(engine.stats.values())
        for attack, count in engine.stats.most_common():
            pct = count / total_attacks * 100
            bar = '█' * int(pct / 5)
            print(f"  {attack:<22} {count:>4} alerts  {bar}")
    else:
        print(colored("  No intrusions detected during this capture.", C.GREEN))

    print(colored("═" * 60, C.BOLD))

# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    print(colored("═" * 60, C.BOLD))
    print(colored("   CODEALPHA — NETWORK INTRUSION DETECTION SYSTEM", C.BOLD))
    print(f"   Started : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"   Monitoring for: SYN Flood, Port Scan, ICMP Flood,")
    print(f"   NULL/XMAS Scans, Suspicious Port Access")
    print(colored("═" * 60, C.BOLD))
    print()

    engine       = DetectionEngine()
    packet_count = 0

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
    except PermissionError:
        print("[ERROR] Root privileges required. Run: sudo python3 nids.py")
        sys.exit(1)
    except OSError:
        print("[ERROR] AF_PACKET not supported on this OS (requires Linux).")
        print("        On Windows use Npcap/WinPcap with scapy instead.")
        sys.exit(1)

    print(colored("  [*] Listening for packets...\n", C.GREEN))

    try:
        while True:
            raw, _ = sock.recvfrom(65535)
            # Strip 14-byte Ethernet header → hand IPv4 to engine
            if len(raw) > 14:
                engine.analyze(raw[14:])
                packet_count += 1

            if MAX_PACKETS and packet_count >= MAX_PACKETS:
                print(f"\n[INFO] Reached {MAX_PACKETS}-packet limit.")
                break

    except KeyboardInterrupt:
        print("\n[INFO] Stopped by user.")
    finally:
        sock.close()
        show_dashboard(engine, packet_count)


if __name__ == '__main__':
    main()
