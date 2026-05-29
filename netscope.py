#!/usr/bin/env python3
"""
NetScope — PCAP Network Traffic Analyzer
=========================================
Parses PCAP files, builds connection tables, tracks flows,
and detects network anomalies (port scans, large transfers, unusual protocols).

Usage:
    python netscope.py <file.pcap> [options]
"""

import argparse
import sys
import os
import json
import csv
import socket
import struct
from collections import defaultdict
from datetime import datetime

# ── Dependency check ──────────────────────────────────────────────────────────
try:
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP, ARP, IPv6, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import dpkt
    DPKT_AVAILABLE = True
except ImportError:
    DPKT_AVAILABLE = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.text import Text
    from rich import box
    from rich.columns import Columns
    from rich.rule import Rule
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False
    console = None

if not SCAPY_AVAILABLE and not DPKT_AVAILABLE:
    print("[ERROR] Install scapy or dpkt: pip install scapy dpkt")
    sys.exit(1)


# ── Constants ─────────────────────────────────────────────────────────────────
VERSION = "1.0.0"
BANNER = r"""
  _   _      _   ____
 | \ | | ___| |_/ ___|  ___ ___  _ __   ___
 |  \| |/ _ \ __\___ \ / __/ _ \| '_ \ / _ \
 | |\  |  __/ |_ ___) | (_| (_) | |_) |  __/
 |_| \_|\___|\__|____/ \___\___/| .__/ \___|
                                 |_|
     PCAP Network Traffic Analyzer  v{version}
"""

WELL_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP",
    143: "IMAP", 161: "SNMP", 179: "BGP", 194: "IRC",
    443: "HTTPS", 445: "SMB", 587: "SMTP-TLS",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "ORACLE", 3306: "MYSQL", 3389: "RDP",
    4444: "METASPLOIT", 5432: "POSTGRESQL", 5900: "VNC",
    6379: "REDIS", 6666: "IRC-ALT", 6667: "IRC",
    8080: "HTTP-ALT", 8443: "HTTPS-ALT", 8888: "HTTP-DEV",
    9200: "ELASTICSEARCH", 27017: "MONGODB",
}

SUSPICIOUS_PORTS = {4444, 1337, 31337, 12345, 54321, 6666, 6667, 9001, 9002}
UNUSUAL_PROTOCOLS = {41, 47, 50, 51, 89, 103, 112}  # IPv6-encap, GRE, ESP, AH, OSPF, PIM, VRRP
PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 41: "IPv6-encap",
               47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 132: "SCTP"}


# ── Flow key helper ───────────────────────────────────────────────────────────
def make_flow_key(src_ip, dst_ip, sport, dport, proto):
    """Bidirectional flow key (sorted so A→B and B→A share same key)."""
    if (src_ip, sport) < (dst_ip, dport):
        return (src_ip, dst_ip, sport, dport, proto)
    return (dst_ip, src_ip, dport, sport, proto)


def bytes_human(n):
    for unit in ["B", "KB", "MB", "GB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def get_service(port):
    return WELL_KNOWN_PORTS.get(port, str(port))


# ── Core analyzer ─────────────────────────────────────────────────────────────
class NetScope:
    def __init__(self, pcap_path, config=None):
        self.pcap_path = pcap_path
        self.config = config or {}

        # Flow table: flow_key → stats dict
        self.flows = defaultdict(lambda: {
            "packets": 0, "bytes": 0,
            "first_seen": None, "last_seen": None,
            "src_ip": "", "dst_ip": "",
            "sport": 0, "dport": 0, "proto": 0,
            "flags": set(), "direction": "→",
        })

        # Per-host stats
        self.host_stats = defaultdict(lambda: {
            "bytes_sent": 0, "bytes_recv": 0,
            "pkts_sent": 0, "pkts_recv": 0,
            "ports_contacted": set(), "src_ports_used": set(),
        })

        # Detection buckets
        self.port_scan_suspects = defaultdict(set)   # src → {dst_ports}
        self.large_transfers = []
        self.unusual_proto_flows = []
        self.suspicious_port_flows = []
        self.dns_queries = []
        self.unencrypted_auth = []       # telnet / ftp / http with auth-like payloads
        self.icmp_sweeps = defaultdict(set)  # src → {dst}
        self.alerts = []

        # Summary counters
        self.total_packets = 0
        self.total_bytes = 0
        self.proto_dist = defaultdict(int)
        self.parse_errors = 0
        self.start_time = None
        self.end_time = None
        self.packet_timestamps = []

    # ── Parsing ───────────────────────────────────────────────────────────────
    def parse(self):
        if SCAPY_AVAILABLE:
            self._parse_scapy()
        else:
            self._parse_dpkt()
        self._post_process()

    def _parse_scapy(self):
        try:
            packets = rdpcap(self.pcap_path)
        except Exception as e:
            _fatal(f"Cannot read PCAP: {e}")

        for pkt in packets:
            try:
                self._process_scapy_pkt(pkt)
            except Exception:
                self.parse_errors += 1

    def _process_scapy_pkt(self, pkt):
        self.total_packets += 1
        pkt_len = len(pkt)
        self.total_bytes += pkt_len

        ts = float(pkt.time)
        self.packet_timestamps.append(ts)
        if self.start_time is None or ts < self.start_time:
            self.start_time = ts
        if self.end_time is None or ts > self.end_time:
            self.end_time = ts

        # ARP
        if pkt.haslayer(ARP):
            self.proto_dist["ARP"] += 1
            return

        if not pkt.haslayer(IP) and not pkt.haslayer(IPv6):
            self.proto_dist["OTHER"] += 1
            return

        ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
        src_ip = ip.src
        dst_ip = ip.dst
        proto_num = ip.proto if hasattr(ip, "proto") else ip.nh

        sport = dport = 0
        flags = set()

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            sport, dport = tcp.sport, tcp.dport
            flag_int = tcp.flags
            if flag_int & 0x02: flags.add("SYN")
            if flag_int & 0x10: flags.add("ACK")
            if flag_int & 0x01: flags.add("FIN")
            if flag_int & 0x04: flags.add("RST")
            if flag_int & 0x08: flags.add("PSH")
            proto_label = "TCP"
            # Check unencrypted protocols
            if dport in (21, 23, 80) and pkt.haslayer(Raw):
                payload = bytes(pkt[Raw]).decode("latin-1", errors="replace").lower()
                if any(k in payload for k in ("user ", "pass ", "login", "authorization:")):
                    self.unencrypted_auth.append({
                        "src": src_ip, "dst": dst_ip,
                        "port": dport, "service": get_service(dport),
                    })

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            sport, dport = udp.sport, udp.dport
            proto_label = "UDP"
            # DNS capture
            if dport == 53 or sport == 53:
                try:
                    from scapy.layers.dns import DNS, DNSQR
                    if pkt.haslayer(DNSQR):
                        qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                        self.dns_queries.append({"src": src_ip, "query": qname, "ts": ts})
                except Exception:
                    pass

        elif pkt.haslayer(ICMP):
            proto_label = "ICMP"
            self.icmp_sweeps[src_ip].add(dst_ip)
        else:
            proto_label = PROTO_NAMES.get(proto_num, f"PROTO-{proto_num}")
            if proto_num in UNUSUAL_PROTOCOLS:
                self.unusual_proto_flows.append({
                    "src": src_ip, "dst": dst_ip,
                    "proto": proto_num, "name": proto_label,
                })

        self.proto_dist[proto_label] += 1

        # Flow tracking
        fkey = make_flow_key(src_ip, dst_ip, sport, dport, proto_num)
        f = self.flows[fkey]
        f["packets"] += 1
        f["bytes"] += pkt_len
        f["src_ip"] = src_ip
        f["dst_ip"] = dst_ip
        f["sport"] = sport
        f["dport"] = dport
        f["proto"] = proto_num
        f["flags"].update(flags)
        if f["first_seen"] is None:
            f["first_seen"] = ts
        f["last_seen"] = ts

        # Host stats
        self.host_stats[src_ip]["bytes_sent"] += pkt_len
        self.host_stats[src_ip]["pkts_sent"] += 1
        self.host_stats[src_ip]["ports_contacted"].add(dport)
        self.host_stats[src_ip]["src_ports_used"].add(sport)
        self.host_stats[dst_ip]["bytes_recv"] += pkt_len
        self.host_stats[dst_ip]["pkts_recv"] += 1

        # Port scan tracking
        self.port_scan_suspects[src_ip].add(dport)

        # Suspicious ports (known C2/backdoor ports only)
        hit_port = None
        if dport in SUSPICIOUS_PORTS:
            hit_port = dport
        elif sport in SUSPICIOUS_PORTS:
            hit_port = sport
        if hit_port is not None:
            self.suspicious_port_flows.append({
                "src": src_ip, "dst": dst_ip,
                "sport": sport, "dport": dport,
                "hit_port": hit_port,
            })

    def _parse_dpkt(self):
        try:
            with open(self.pcap_path, "rb") as f:
                pcap = dpkt.pcap.Reader(f)
                for ts, buf in pcap:
                    try:
                        self._process_dpkt_pkt(ts, buf)
                    except Exception:
                        self.parse_errors += 1
        except Exception as e:
            _fatal(f"Cannot read PCAP: {e}")

    def _process_dpkt_pkt(self, ts, buf):
        self.total_packets += 1
        pkt_len = len(buf)
        self.total_bytes += pkt_len
        self.packet_timestamps.append(ts)
        if self.start_time is None: self.start_time = ts
        self.end_time = ts

        try:
            eth = dpkt.ethernet.Ethernet(buf)
        except Exception:
            return

        if not isinstance(eth.data, dpkt.ip.IP):
            if isinstance(eth.data, dpkt.arp.ARP):
                self.proto_dist["ARP"] += 1
            else:
                self.proto_dist["OTHER"] += 1
            return

        ip = eth.data
        src_ip = socket.inet_ntoa(ip.src)
        dst_ip = socket.inet_ntoa(ip.dst)
        proto_num = ip.p

        sport = dport = 0
        proto_label = PROTO_NAMES.get(proto_num, f"PROTO-{proto_num}")

        if isinstance(ip.data, dpkt.tcp.TCP):
            tcp = ip.data
            sport, dport = tcp.sport, tcp.dport
            proto_label = "TCP"
        elif isinstance(ip.data, dpkt.udp.UDP):
            udp = ip.data
            sport, dport = udp.sport, udp.dport
            proto_label = "UDP"
        elif isinstance(ip.data, dpkt.icmp.ICMP):
            proto_label = "ICMP"
            self.icmp_sweeps[src_ip].add(dst_ip)
        elif proto_num in UNUSUAL_PROTOCOLS:
            self.unusual_proto_flows.append({
                "src": src_ip, "dst": dst_ip,
                "proto": proto_num, "name": proto_label,
            })

        self.proto_dist[proto_label] += 1

        fkey = make_flow_key(src_ip, dst_ip, sport, dport, proto_num)
        f = self.flows[fkey]
        f["packets"] += 1
        f["bytes"] += pkt_len
        f["src_ip"] = src_ip
        f["dst_ip"] = dst_ip
        f["sport"] = sport
        f["dport"] = dport
        f["proto"] = proto_num
        if f["first_seen"] is None:
            f["first_seen"] = ts
        f["last_seen"] = ts

        self.host_stats[src_ip]["bytes_sent"] += pkt_len
        self.host_stats[src_ip]["pkts_sent"] += 1
        self.host_stats[src_ip]["ports_contacted"].add(dport)
        self.host_stats[dst_ip]["bytes_recv"] += pkt_len
        self.host_stats[dst_ip]["pkts_recv"] += 1
        self.port_scan_suspects[src_ip].add(dport)

        hit_port = None
        if dport in SUSPICIOUS_PORTS:
            hit_port = dport
        elif sport in SUSPICIOUS_PORTS:
            hit_port = sport
        if hit_port is not None:
            self.suspicious_port_flows.append({
                "src": src_ip, "dst": dst_ip,
                "sport": sport, "dport": dport,
                "hit_port": hit_port,
            })

    # ── Post-processing & detection ───────────────────────────────────────────
    def _post_process(self):
        LARGE_TRANSFER_THRESHOLD = self.config.get("large_transfer_mb", 10) * 1024 * 1024
        PORT_SCAN_THRESHOLD = self.config.get("port_scan_threshold", 15)
        ICMP_SWEEP_THRESHOLD = self.config.get("icmp_sweep_threshold", 10)

        # Large transfers
        for fkey, f in self.flows.items():
            if f["bytes"] >= LARGE_TRANSFER_THRESHOLD:
                self.large_transfers.append({
                    "src": f["src_ip"], "dst": f["dst_ip"],
                    "bytes": f["bytes"], "packets": f["packets"],
                    "dport": f["dport"],
                })

        # Port scans
        for src, ports in self.port_scan_suspects.items():
            if len(ports) >= PORT_SCAN_THRESHOLD:
                self.alerts.append({
                    "type": "PORT_SCAN",
                    "severity": "HIGH",
                    "detail": f"{src} contacted {len(ports)} unique ports",
                    "src": src,
                    "ports_hit": len(ports),
                })

        # ICMP sweeps
        for src, targets in self.icmp_sweeps.items():
            if len(targets) >= ICMP_SWEEP_THRESHOLD:
                self.alerts.append({
                    "type": "ICMP_SWEEP",
                    "severity": "MEDIUM",
                    "detail": f"{src} sent ICMP to {len(targets)} hosts",
                    "src": src,
                    "hosts_hit": len(targets),
                })

        # Large transfer alerts
        for lt in self.large_transfers:
            self.alerts.append({
                "type": "LARGE_TRANSFER",
                "severity": "MEDIUM",
                "detail": f"{lt['src']} → {lt['dst']} : {bytes_human(lt['bytes'])} on port {lt['dport']}",
                "src": lt["src"],
            })

        # Unusual protocols
        seen_unusual = set()
        for u in self.unusual_proto_flows:
            key = (u["src"], u["dst"], u["proto"])
            if key not in seen_unusual:
                seen_unusual.add(key)
                self.alerts.append({
                    "type": "UNUSUAL_PROTOCOL",
                    "severity": "LOW",
                    "detail": f"{u['src']} → {u['dst']} using {u['name']} (proto {u['proto']})",
                    "src": u["src"],
                })

        # Suspicious port alerts
        seen_susp = set()
        for s in self.suspicious_port_flows:
            key = (s["src"], s["hit_port"])
            if key not in seen_susp:
                seen_susp.add(key)
                self.alerts.append({
                    "type": "SUSPICIOUS_PORT",
                    "severity": "HIGH",
                    "detail": f"{s['src']} → {s['dst']} on port {s['hit_port']} (known C2/backdoor port)",
                    "src": s["src"],
                })

        # Unencrypted auth
        seen_auth = set()
        for a in self.unencrypted_auth:
            key = (a["src"], a["service"])
            if key not in seen_auth:
                seen_auth.add(key)
                self.alerts.append({
                    "type": "CLEARTEXT_AUTH",
                    "severity": "CRITICAL",
                    "detail": f"{a['src']} → {a['dst']} cleartext credentials on {a['service']}:{a['port']}",
                    "src": a["src"],
                })

    # ── Report builders ───────────────────────────────────────────────────────
    def get_summary(self):
        duration = (self.end_time - self.start_time) if (self.start_time and self.end_time) else 0
        pps = self.total_packets / duration if duration > 0 else 0
        bps = self.total_bytes / duration if duration > 0 else 0
        return {
            "file": os.path.basename(self.pcap_path),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_flows": len(self.flows),
            "unique_hosts": len(self.host_stats),
            "duration_sec": round(duration, 2),
            "avg_pps": round(pps, 1),
            "avg_bps": round(bps, 1),
            "parse_errors": self.parse_errors,
            "start_time": datetime.fromtimestamp(self.start_time).isoformat() if self.start_time else "N/A",
            "end_time": datetime.fromtimestamp(self.end_time).isoformat() if self.end_time else "N/A",
            "proto_distribution": dict(self.proto_dist),
            "alert_count": len(self.alerts),
        }

    def get_top_flows(self, n=20):
        sorted_flows = sorted(self.flows.values(), key=lambda f: f["bytes"], reverse=True)
        return sorted_flows[:n]

    def get_top_talkers(self, n=10):
        hosts = []
        for ip, stats in self.host_stats.items():
            total = stats["bytes_sent"] + stats["bytes_recv"]
            hosts.append({"ip": ip, "total_bytes": total, **stats})
        return sorted(hosts, key=lambda h: h["total_bytes"], reverse=True)[:n]


# ── Output / display ──────────────────────────────────────────────────────────
class Reporter:
    def __init__(self, analyzer: NetScope, args):
        self.a = analyzer
        self.args = args

    def print_rich(self):
        c = console
        summary = self.a.get_summary()

        c.print()
        c.print(f"[bold cyan]{BANNER.format(version=VERSION)}[/bold cyan]")
        c.print(Rule(style="cyan"))

        # ── File summary panel ────────────────────────────────────────────────
        duration_str = f"{summary['duration_sec']:.1f}s"
        s = summary
        info_lines = [
            f"[bold]File:[/bold]          {s['file']}",
            f"[bold]Capture span:[/bold]  {s['start_time']}  →  {s['end_time']}",
            f"[bold]Duration:[/bold]      {duration_str}",
            f"[bold]Total packets:[/bold] {s['total_packets']:,}  ({bytes_human(s['total_bytes'])})",
            f"[bold]Avg throughput:[/bold]{bytes_human(s['avg_bps'])}/s  ({s['avg_pps']} pps)",
            f"[bold]Unique flows:[/bold]  {s['total_flows']:,}",
            f"[bold]Unique hosts:[/bold]  {s['unique_hosts']:,}",
        ]
        if s["parse_errors"]:
            info_lines.append(f"[bold red]Parse errors:[/bold red]   {s['parse_errors']}")

        c.print(Panel("\n".join(info_lines), title="[bold white]📡 Capture Summary[/bold white]",
                      border_style="cyan", expand=False))

        # ── Protocol distribution ──────────────────────────────────────────────
        c.print()
        c.print("[bold white]Protocol Distribution[/bold white]")
        proto_table = Table(box=box.SIMPLE_HEAVY, show_header=True,
                            header_style="bold magenta")
        proto_table.add_column("Protocol", style="cyan")
        proto_table.add_column("Packets", justify="right")
        proto_table.add_column("Share", justify="right")
        proto_table.add_column("Bar", no_wrap=True)

        total_pkts = max(sum(self.a.proto_dist.values()), 1)
        for proto, count in sorted(self.a.proto_dist.items(), key=lambda x: -x[1]):
            pct = count / total_pkts * 100
            bar_len = int(pct / 2)
            bar = "█" * bar_len
            proto_table.add_row(proto, f"{count:,}", f"{pct:.1f}%", f"[green]{bar}[/green]")
        c.print(proto_table)

        # ── Top flows ─────────────────────────────────────────────────────────
        c.print()
        c.print("[bold white]Top 15 Flows by Volume[/bold white]")
        flow_table = Table(box=box.SIMPLE_HEAVY, show_header=True,
                           header_style="bold magenta")
        flow_table.add_column("Source IP", style="cyan")
        flow_table.add_column("Dst IP")
        flow_table.add_column("Service", style="yellow")
        flow_table.add_column("Proto")
        flow_table.add_column("Packets", justify="right")
        flow_table.add_column("Bytes", justify="right")
        flow_table.add_column("Duration", justify="right")

        for f in self.a.get_top_flows(15):
            proto_name = PROTO_NAMES.get(f["proto"], str(f["proto"]))
            service = get_service(f["dport"])
            dur = ""
            if f["first_seen"] and f["last_seen"]:
                dur = f"{f['last_seen'] - f['first_seen']:.2f}s"
            flow_table.add_row(
                f["src_ip"], f["dst_ip"], service, proto_name,
                f"{f['packets']:,}", bytes_human(f["bytes"]), dur,
            )
        c.print(flow_table)

        # ── Top talkers ───────────────────────────────────────────────────────
        c.print()
        c.print("[bold white]Top Talkers[/bold white]")
        talker_table = Table(box=box.SIMPLE_HEAVY, show_header=True,
                             header_style="bold magenta")
        talker_table.add_column("IP Address", style="cyan")
        talker_table.add_column("Sent", justify="right")
        talker_table.add_column("Received", justify="right")
        talker_table.add_column("Total", justify="right")
        talker_table.add_column("Ports touched", justify="right")

        for h in self.a.get_top_talkers(10):
            talker_table.add_row(
                h["ip"],
                bytes_human(h["bytes_sent"]),
                bytes_human(h["bytes_recv"]),
                bytes_human(h["total_bytes"]),
                str(len(h["ports_contacted"])),
            )
        c.print(talker_table)

        # ── Alerts ────────────────────────────────────────────────────────────
        c.print()
        c.print(Rule("[bold red]🚨 Security Alerts[/bold red]", style="red"))

        if not self.a.alerts:
            c.print("[bold green]✔ No anomalies detected.[/bold green]")
        else:
            severity_color = {
                "CRITICAL": "bold red",
                "HIGH": "red",
                "MEDIUM": "yellow",
                "LOW": "blue",
            }
            alert_table = Table(box=box.SIMPLE_HEAVY, show_header=True,
                                header_style="bold red")
            alert_table.add_column("Severity")
            alert_table.add_column("Type", style="bold")
            alert_table.add_column("Detail")

            # Deduplicate for display
            seen = set()
            for alert in sorted(self.a.alerts, key=lambda x: ("CRITICAL","HIGH","MEDIUM","LOW").index(x["severity"])):
                key = (alert["type"], alert["detail"])
                if key in seen:
                    continue
                seen.add(key)
                sev = alert["severity"]
                col = severity_color.get(sev, "white")
                alert_table.add_row(
                    f"[{col}]{sev}[/{col}]",
                    alert["type"],
                    alert["detail"],
                )
            c.print(alert_table)

        # ── DNS queries (if any) ───────────────────────────────────────────────
        if self.a.dns_queries and not self.args.no_dns:
            c.print()
            c.print("[bold white]DNS Queries (sample)[/bold white]")
            dns_table = Table(box=box.SIMPLE_HEAVY, show_header=True,
                              header_style="bold magenta")
            dns_table.add_column("Source", style="cyan")
            dns_table.add_column("Query")
            for q in self.a.dns_queries[:30]:
                dns_table.add_row(q["src"], q["query"])
            c.print(dns_table)

        c.print()
        c.print(Rule(style="cyan"))
        c.print(f"[dim]NetScope {VERSION} | {len(self.a.alerts)} alert(s) | "
                f"{len(self.a.flows)} flow(s) | Analysis complete[/dim]")
        c.print()

    def print_plain(self):
        summary = self.a.get_summary()
        print(BANNER.format(version=VERSION))
        print("=" * 60)
        print("CAPTURE SUMMARY")
        print("=" * 60)
        for k, v in summary.items():
            if k == "proto_distribution":
                continue
            print(f"  {k:<22}: {v}")
        print()
        print("PROTOCOL DISTRIBUTION")
        print("-" * 40)
        for proto, count in sorted(self.a.proto_dist.items(), key=lambda x: -x[1]):
            print(f"  {proto:<10}: {count:,}")
        print()
        print("ALERTS")
        print("-" * 40)
        if not self.a.alerts:
            print("  No anomalies detected.")
        else:
            for a in self.a.alerts:
                print(f"  [{a['severity']}] {a['type']}: {a['detail']}")

    def export_json(self, path):
        data = {
            "meta": {"tool": "NetScope", "version": VERSION,
                     "generated": datetime.now().isoformat()},
            "summary": self.a.get_summary(),
            "alerts": self.a.alerts,
            "top_flows": [
                {k: v for k, v in f.items() if k != "flags"}
                for f in self.a.get_top_flows(50)
            ],
            "top_talkers": [
                {k: (list(v) if isinstance(v, set) else v)
                 for k, v in h.items()}
                for h in self.a.get_top_talkers(20)
            ],
            "dns_queries": self.a.dns_queries[:100],
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        _info(f"JSON report saved: {path}")

    def export_csv(self, path):
        with open(path, "w", newline="") as f:
            fieldnames = ["src_ip", "dst_ip", "sport", "dport",
                          "proto", "packets", "bytes", "first_seen", "last_seen"]
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for flow in self.a.get_top_flows(9999):
                writer.writerow({
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "sport": flow["sport"],
                    "dport": flow["dport"],
                    "proto": PROTO_NAMES.get(flow["proto"], flow["proto"]),
                    "packets": flow["packets"],
                    "bytes": flow["bytes"],
                    "first_seen": flow["first_seen"],
                    "last_seen": flow["last_seen"],
                })
        _info(f"CSV flow table saved: {path}")

    def export_txt(self, path):
        import io
        old_stdout = sys.stdout
        sys.stdout = buffer = io.StringIO()
        self.print_plain()
        sys.stdout = old_stdout
        with open(path, "w") as f:
            f.write(buffer.getvalue())
        _info(f"Text report saved: {path}")


# ── Helpers ───────────────────────────────────────────────────────────────────
def _info(msg):
    if RICH_AVAILABLE:
        console.print(f"[green]✔[/green] {msg}")
    else:
        print(f"[INFO] {msg}")

def _fatal(msg):
    if RICH_AVAILABLE:
        console.print(f"[bold red]FATAL:[/bold red] {msg}")
    else:
        print(f"[FATAL] {msg}")
    sys.exit(1)


# ── CLI ───────────────────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        description="NetScope — PCAP Network Traffic Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python netscope.py capture.pcap
  python netscope.py capture.pcap --out report.json --format json
  python netscope.py capture.pcap --out flows.csv --format csv
  python netscope.py capture.pcap --large-transfer-mb 5 --port-scan-threshold 10
  python netscope.py capture.pcap --no-color --out report.txt --format txt
        """
    )
    p.add_argument("pcap", help="Path to .pcap or .pcapng file")
    p.add_argument("--out", "-o", metavar="FILE",
                   help="Write report to file (json | csv | txt)")
    p.add_argument("--format", "-f", choices=["json", "csv", "txt"],
                   help="Output format (auto-detected from --out extension if omitted)")
    p.add_argument("--large-transfer-mb", type=float, default=10,
                   metavar="MB",
                   help="Flag flows exceeding this size in MB (default: 10)")
    p.add_argument("--port-scan-threshold", type=int, default=15,
                   metavar="N",
                   help="Flag hosts contacting more than N unique ports (default: 15)")
    p.add_argument("--icmp-sweep-threshold", type=int, default=10,
                   metavar="N",
                   help="Flag ICMP sweeps hitting more than N hosts (default: 10)")
    p.add_argument("--no-dns", action="store_true",
                   help="Skip DNS query display in report")
    p.add_argument("--no-color", action="store_true",
                   help="Disable color output (plain text mode)")
    p.add_argument("--version", action="version", version=f"NetScope {VERSION}")
    return p


def detect_format(path):
    if path:
        ext = os.path.splitext(path)[1].lower().lstrip(".")
        if ext in ("json", "csv", "txt"):
            return ext
    return None


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not os.path.isfile(args.pcap):
        _fatal(f"File not found: {args.pcap}")

    config = {
        "large_transfer_mb": args.large_transfer_mb,
        "port_scan_threshold": args.port_scan_threshold,
        "icmp_sweep_threshold": args.icmp_sweep_threshold,
    }

    use_rich = RICH_AVAILABLE and not args.no_color

    # Parse
    if use_rich:
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Parsing packets..."),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            transient=True,
        ) as progress:
            task = progress.add_task("parsing", total=None)
            analyzer = NetScope(args.pcap, config)
            analyzer.parse()
            progress.update(task, completed=100, total=100)
    else:
        print(f"[*] Parsing {args.pcap} ...")
        analyzer = NetScope(args.pcap, config)
        analyzer.parse()
        print(f"[*] Done. {analyzer.total_packets:,} packets, {len(analyzer.flows):,} flows.")

    reporter = Reporter(analyzer, args)

    # Display
    if use_rich:
        reporter.print_rich()
    else:
        reporter.print_plain()

    # Export
    fmt = args.format or detect_format(args.out)
    if args.out and fmt:
        if fmt == "json":
            reporter.export_json(args.out)
        elif fmt == "csv":
            reporter.export_csv(args.out)
        elif fmt == "txt":
            reporter.export_txt(args.out)
    elif args.out and not fmt:
        _fatal("Cannot detect output format. Use --format json|csv|txt")


if __name__ == "__main__":
    main()
