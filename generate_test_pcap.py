#!/usr/bin/env python3
"""Generate a test PCAP with realistic traffic patterns for NetScope demo."""
from scapy.all import *
import random, time

random.seed(42)
pkts = []
base_ts = time.time() - 300  # 5 minutes ago

def ts(offset): return base_ts + offset

# Helpers
def tcp_pkt(src, dst, sport, dport, flags="S", payload=b"", t=0):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / Raw(load=payload)

def udp_pkt(src, dst, sport, dport, payload=b"", t=0):
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=payload)

# ─── Normal HTTP traffic ─────────────────────────────────────────────
for i in range(200):
    pkts.append(tcp_pkt("192.168.1.10", "203.0.113.5", 50000+i, 80,
                        payload=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
    pkts.append(tcp_pkt("203.0.113.5", "192.168.1.10", 80, 50000+i,
                        payload=b"HTTP/1.1 200 OK\r\n\r\n" + b"A"*1024))

# ─── HTTPS traffic ───────────────────────────────────────────────────
for i in range(100):
    pkts.append(tcp_pkt("192.168.1.15", "1.1.1.1", 60000+i, 443, payload=b"\x16\x03\x01"))

# ─── DNS queries ─────────────────────────────────────────────────────
from scapy.layers.dns import DNS, DNSQR, DNSRR
domains = ["google.com", "facebook.com", "evil-c2-domain.ru", "api.github.com",
           "malware-dropper.xyz", "microsoft.com"]
for i, d in enumerate(domains * 5):
    pkts.append(IP(src="192.168.1.10", dst="8.8.8.8") /
                UDP(sport=50000+i, dport=53) /
                DNS(rd=1, qd=DNSQR(qname=d)))

# ─── Port scan from attacker ──────────────────────────────────────────
for port in range(1, 1025):
    pkts.append(tcp_pkt("10.0.0.99", "192.168.1.10", 54321, port, flags="S"))

# ─── Large file transfer ──────────────────────────────────────────────
chunk = b"X" * 60000
for i in range(300):
    pkts.append(tcp_pkt("192.168.1.20", "192.168.1.5", 45000, 8080,
                        payload=chunk))

# ─── Telnet with cleartext creds ─────────────────────────────────────
pkts.append(tcp_pkt("10.0.0.5", "192.168.1.50", 44444, 23,
                    payload=b"User admin\r\nPass secret123\r\n"))

# ─── FTP cleartext login ──────────────────────────────────────────────
pkts.append(tcp_pkt("192.168.1.30", "192.168.1.50", 33333, 21,
                    payload=b"USER ftpuser\r\nPASS hunter2\r\n"))

# ─── HTTP with Authorization header ──────────────────────────────────
pkts.append(tcp_pkt("192.168.1.10", "10.0.0.1", 55555, 80,
                    payload=b"GET /api HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"))

# ─── Suspicious port (4444 metasploit) ───────────────────────────────
pkts.append(tcp_pkt("10.0.0.99", "192.168.1.10", 54321, 4444,
                    payload=b"\x90\x90\x90\xcc"))

# ─── ICMP sweep ───────────────────────────────────────────────────────
for i in range(1, 50):
    pkts.append(IP(src="10.0.0.99", dst=f"192.168.1.{i}") / ICMP())

# ─── GRE tunnel (unusual protocol) ───────────────────────────────────
pkts.append(IP(src="192.168.1.100", dst="203.0.113.200", proto=47) /
            Raw(load=b"\x00\x00\x08\x00" + b"\x00"*20))

# Shuffle packets to simulate real capture
random.shuffle(pkts)

print(f"[*] Writing {len(pkts)} packets to test_capture.pcap ...")
wrpcap("test_capture.pcap", pkts)
print("[✓] test_capture.pcap created")
