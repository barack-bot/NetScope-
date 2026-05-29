# NetScope — PCAP Network Traffic Analyzer

**Turn any packet capture into actionable intelligence in seconds.**

NetScope is a command-line Python tool that parses `.pcap` and `.pcapng` files, builds
complete connection flow tables, and automatically detects network anomalies — port scans,
large data transfers, cleartext credentials, ICMP sweeps, unusual protocols, and backdoor
port usage.

---

## Features

| Capability | Details |
|---|---|
| **PCAP parsing** | Supports scapy (primary) and dpkt (fallback). Works on `.pcap` and `.pcapng` |
| **Flow tracking** | Bidirectional connection table with bytes, packets, duration per flow |
| **Protocol breakdown** | TCP / UDP / ICMP / ARP / GRE / ESP / custom protocol numbers |
| **Top talkers** | Ranks hosts by total volume (sent + received) |
| **Port scan detection** | Flags source IPs contacting unusually many unique destination ports |
| **ICMP sweep detection** | Detects hosts probing large numbers of targets via ICMP |
| **Large transfer flagging** | Configurable threshold (default: 10 MB per flow) |
| **Unusual protocol detection** | GRE, ESP, AH, OSPF, PIM, VRRP and others |
| **Backdoor port alerts** | Known C2/RAT ports: 4444, 1337, 31337, 6666, 9001, etc. |
| **Cleartext credential detection** | Sniffs credential patterns over Telnet, FTP, HTTP |
| **DNS query extraction** | Lists DNS queries with source IP |
| **Export formats** | JSON, CSV, plain text |
| **Color terminal output** | Rich-powered tables and progress bars (optional) |

---

## Requirements

```
Python 3.8+
scapy       (primary parser)
dpkt        (fallback parser)
rich        (optional — color output)
```

Install dependencies:
```bash
pip install scapy dpkt rich
```

---

## Installation

No installation required. Just download `netscope.py` and run it directly.

```bash
python3 netscope.py --help
```

---

## Usage

### Basic analysis (color terminal output)
the capture.pcap is a wireshark file you must save after a network capture(run a wireshark network scan to get the file)
```bash
python3 netscope.py capture.pcap
```

### Export to JSON
```bash
python3 netscope.py capture.pcap --out report.json
```

### Export flow table to CSV
```bash
python3 netscope.py capture.pcap --out flows.csv
```

### Plain text report (no color)
```bash
python3 netscope.py capture.pcap --no-color --out report.txt
```

### Tune detection thresholds
```bash
# Flag hosts that hit more than 10 ports (default: 15)
python3 netscope.py capture.pcap --port-scan-threshold 10

# Flag flows over 5 MB (default: 10 MB)
python3 netscope.py capture.pcap --large-transfer-mb 5

# Flag ICMP sweeps to more than 5 hosts (default: 10)
python3 netscope.py capture.pcap --icmp-sweep-threshold 5
```

---

## Output: What you get

### Summary panel
- Total packets, bytes, flows, unique hosts
- Capture duration and average throughput
- Parse error count

### Protocol distribution
- Packet count and percentage per protocol
- ASCII bar chart

### Top 15 flows by volume
- Source/destination IP, service name, protocol
- Packet count, bytes transferred, flow duration

### Top 10 talkers
- Bytes sent, received, and total per host
- Unique destination ports contacted

### Security alerts (auto-detected)
| Severity | Alert Type | Trigger condition |
|---|---|---|
| CRITICAL | CLEARTEXT_AUTH | Credential keywords seen on Telnet/FTP/HTTP |
| HIGH | PORT_SCAN | Host contacts > N unique ports |
| HIGH | SUSPICIOUS_PORT | Traffic on known C2/backdoor port |
| MEDIUM | ICMP_SWEEP | Host pings > N unique targets |
| MEDIUM | LARGE_TRANSFER | Flow exceeds size threshold |
| LOW | UNUSUAL_PROTOCOL | Non-standard IP protocol number |

### DNS queries
- First 30 unique DNS queries with source IP

---

## JSON report structure

```json
{
  "meta": { "tool": "NetScope", "version": "1.0.0", "generated": "..." },
  "summary": { "total_packets": 1908, "total_flows": 1409, ... },
  "alerts": [ { "type": "PORT_SCAN", "severity": "HIGH", "detail": "..." } ],
  "top_flows": [ { "src_ip": "...", "bytes": 18012000, ... } ],
  "top_talkers": [ { "ip": "...", "total_bytes": ... } ],
  "dns_queries": [ { "src": "...", "query": "evil-c2-domain.ru" } ]
}
```

---

## Use cases

- **Blue team / SOC analysts** — Quick triage of captured traffic to find anomalies
- **Penetration testers** — Validate attack detection; document what traffic a test generated
- **Forensics and incident response** — Extract IOCs and suspicious flows from evidence PCAPs
- **Students and labs** — Learn network analysis with real PCAP files
- **CTF players** — Rapid flow and protocol analysis for packet-based challenges

---

## Sample output

```
  _   _      _   ____
 | \ | | ___| |_/ ___|  ___ ___  _ __   ___
 |  \| |/ _ \ __\___ \ / __/ _ \| '_ \ / _ \
 | |\  |  __/ |_ ___) | (_| (_) | |_) |  __/
 |_| \_|\___|\__|____/ \___\___/| .__/ \___|
                                 |_|
     PCAP Network Traffic Analyzer  v1.0.0

ALERTS
----------------------------------------
  [CRITICAL] CLEARTEXT_AUTH: 192.168.1.10 → 10.0.0.1 cleartext credentials on HTTP:80
  [HIGH]     PORT_SCAN: 10.0.0.99 contacted 1026 unique ports
  [HIGH]     SUSPICIOUS_PORT: 10.0.0.99 → 192.168.1.10 on port 4444
  [MEDIUM]   LARGE_TRANSFER: 192.168.1.20 → 192.168.1.5 : 17.2 MB on port 8080
  [MEDIUM]   ICMP_SWEEP: 10.0.0.99 sent ICMP to 49 hosts
  [LOW]      UNUSUAL_PROTOCOL: 192.168.1.100 → 203.0.113.200 using GRE (proto 47)
```

---

## Notes

- Timestamps in flow tables are Unix epoch (float). Convert with `datetime.fromtimestamp()`
- DNS extraction requires scapy's DNS layer; dpkt fallback skips DNS
- Cleartext credential detection uses keyword heuristics, not deep packet reassembly
- IPv6 packet support is partial (flow tracking works; service identification limited)

---

## License

Single-user license. Do not redistribute or resell this software.

---

*Built for analysts who need answers fast.*
