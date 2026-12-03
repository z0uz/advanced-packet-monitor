# Advanced Packet Monitor

A network monitor with a live web dashboard, local AI analysis (Ollama), and an offline **PCAP analyzer that dumps everything in a capture file as raw text**.

> ⚠️ Only use this on networks you own or are explicitly authorized to monitor. Some start scripts use ARP spoofing (MITM). See [SECURITY.md](SECURITY.md).

![PCAP analysis tab](docs/dashboard-pcap-tab.png)

---

## Features

**Live monitoring**
- Packet capture with Scapy (IPv4, IPv6, ARP, ICMP, TCP, UDP, DNS, HTTP, TLS SNI, Wi-Fi monitor-mode frames)
- Real-time dashboard on port 9000: activity feed, devices, connections, protocols, packets, sites, DNS, HTTP
- Security alerts: port scans (15+ ports in 60 s), ARP spoofing (IP → MAC changes), cleartext/risky services, with cooldowns so alerts don't flood
- AI traffic summary through a local Ollama model, run without blocking capture
- Export the live capture to `.pcap`, save every packet to disk (`-w`), or replay a capture into the dashboard (`--replay`)

**PCAP analysis (no root needed)**
- Works on `.pcap` and `.pcapng`. Uses Wireshark's `tshark` dissectors when installed, otherwise Scapy.
- The report contains:
  - File info: format, link type, SHA-256/MD5, packet/byte counts, duration, rates
  - Protocol hierarchy and full layer stacks
  - TCP/UDP conversations and endpoints (with MACs and resolved names)
  - DNS queries and answers
  - HTTP requests/responses with headers and decoded bodies (gzip, deflate, brotli, chunked)
  - TLS ClientHello/ServerHello: SNI, ALPN, versions, ciphers, JA3/JA3S
  - Cleartext credentials, tokens and cookies: HTTP Basic/forms/query strings, FTP, Telnet, SMTP/IMAP/POP3 auth, SNMP communities
  - Indicators: domains, URLs, emails, public IPs
  - Alerts: port scans, host sweeps, ARP spoofing, DNS tunneling/DGA, NXDOMAIN bursts, RST floods, cleartext protocols, large uploads, …
  - tshark protocol hierarchy and expert info
  - Every TCP/UDP stream reassembled as text, like Wireshark's "Follow Stream"
  - A full per-packet decode of every layer and field plus hex dump
- Also available in the dashboard: **PCAP ANALYSIS** tab with upload/drag-and-drop, search, and `.txt` download

---

## Install

```bash
git clone https://github.com/z0uz/advanced-packet-monitor.git
cd advanced-packet-monitor
pip3 install -r requirements.txt

# optional but recommended
sudo apt install tshark tcpdump      # richer packet decode, BPF filtering
# optional: AI analysis
curl -fsSL https://ollama.com/install.sh | sh && ollama serve
```

Requires Python 3.8+. Live capture needs root; PCAP analysis does not.

---

## PCAP analysis

```bash
python3 advanced_packet_monitor.py --pcap capture.pcap                 # full report to stdout
python3 advanced_packet_monitor.py --pcap capture.pcap -o report.txt   # write to a file
python3 advanced_packet_monitor.py --pcap capture.pcap --skip packets  # shorter: no per-packet decode
python3 advanced_packet_monitor.py --pcap capture.pcap --filter "host 10.0.0.5 and tcp port 80"
python3 advanced_packet_monitor.py --pcap capture.pcap --extract out/  # save HTTP bodies/files

python3 pcap_analyzer.py capture.pcap                                  # same thing, standalone
```

Try it on the bundled sample (fake traffic with HTTP, FTP, SMTP, Telnet, TLS, DNS, SNMP, a port scan and ARP spoofing):

```bash
python3 pcap_analyzer.py samples/demo.pcap --skip packets | less
```

| Option | Description |
|---|---|
| `-o FILE` | Write the report to a file instead of stdout |
| `--sections a,b` | Only these sections: `info, hierarchy, conversations, endpoints, dns, http, tls, credentials, iocs, alerts, tshark, streams, packets` |
| `--skip a,b` | Leave sections out (e.g. `packets`) |
| `--filter BPF` | tcpdump/BPF filter applied before analysis |
| `--display-filter F` | Wireshark display filter for the packet section (tshark) |
| `--engine auto\|tshark\|scapy` | Packet decoder |
| `--no-hex` | No hex dumps in the packet section |
| `--max-packets N` | Only the first N packets |
| `--max-stream-bytes N` | Payload bytes kept per stream direction (default 10 MB, 0 = unlimited) |
| `--max-binary N` | Hex bytes shown per binary chunk in streams (default 2048, 0 = unlimited) |
| `--extract DIR` | Save HTTP bodies into DIR |

TLS application data stays encrypted. To decrypt, capture with `SSLKEYLOGFILE` and open the file in Wireshark.

---

## Live monitor

```bash
sudo python3 advanced_packet_monitor.py -i wlan0            # passive capture + dashboard
sudo python3 advanced_packet_monitor.py -i wlan0 -w out.pcap  # also save packets
python3 advanced_packet_monitor.py --replay capture.pcap     # load a capture into the dashboard
```

Open **http://localhost:9000**.

| Option / env var | Description |
|---|---|
| `-i, --interface` | Capture interface |
| `-p, --port` | Dashboard port (default 9000) |
| `--host` | Bind address (default `0.0.0.0`; use `127.0.0.1` to keep it local) |
| `-w, --write FILE` | Append every captured packet to a pcap |
| `--replay FILE` | Feed a pcap into the dashboard instead of sniffing |
| `OLLAMA_URL`, `OLLAMA_MODEL` | AI backend (default `http://localhost:11434`, `qwen3-coder:480b-cloud`) |
| `MONITOR_KEEP_PACKETS` | Packets kept in memory for export (default 10000) |
| `PCAP_MAX_UPLOAD_MB` | Dashboard upload limit (default 500) |

### Start scripts

| Script | What it does |
|---|---|
| `start_passive_monitor.sh` | Promiscuous mode only, no network changes (safe) |
| `start_monitor_mode.sh` | Wi-Fi monitor mode on an external adapter (wlan1), main connection untouched |
| `monitor.sh` | Monitor mode on a USB adapter, restores Wi-Fi on exit |
| `start_complete_monitor.sh [iface]` | ARP-spoof MITM of the local subnet (auto-detected; override with `SUBNET=`, `PORT=`) |
| `start_mitm_monitor.sh` | Older MITM variant; flushes iptables and can break connectivity |
| `check_status.sh` | Checks that capture, dashboard and MITM are running |

---

## API

| Endpoint | Description |
|---|---|
| `GET /api/full-stats` | Everything the dashboard shows |
| `GET /api/ai-analysis` | Latest AI summary |
| `GET /api/packet/<id>` | One captured packet |
| `POST /api/pcap/analyze` | Upload a capture (`file` form field; optional `skip`, `sections`, `filter`, `display_filter`, `no_hex`, `max_packets`) → JSON with the report |
| `GET /api/pcap/report/<id>` | Download a generated report (`?inline=1` to view) |
| `GET /api/export.pcap` | Download the live capture buffer |
| `GET /api/export/report` | Raw-text report of the live capture buffer |

---

## Project layout

```
advanced_packet_monitor.py   live capture, alerts, AI, Flask dashboard + API, --pcap/--replay
pcap_analyzer.py             raw-text PCAP analyzer (CLI and dashboard backend)
templates/                   dashboard and packet detail pages
samples/demo.pcap            synthetic demo capture
config.py                    defaults
*.sh                         start / status scripts
AI_SETUP.md, OLLAMA_FIX.md   AI setup and troubleshooting
SECURITY.md                  legal and privacy notes
```

---

## Security notes

- The dashboard has no authentication. Bind to `127.0.0.1` (`--host`) or firewall port 9000 on shared networks.
- Reports show captured passwords and tokens in cleartext on purpose. Treat reports and captures as sensitive; `.gitignore` excludes them.
