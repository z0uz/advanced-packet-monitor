# Advanced Packet Monitor

A network monitor with a live web dashboard, local AI analysis (Ollama), and an offline **PCAP analyzer that dumps everything in a capture file as raw text**.

> ⚠️ Only use this on networks you own or are explicitly authorized to monitor. Some start scripts use ARP spoofing (MITM). See [SECURITY.md](SECURITY.md).

![Overview Dashboard](docs/dashboard-overview.png)

<details>
<summary>More screenshots (Secret &amp; Encryption Audit, PCAP Lab)</summary>

![Secret & Encryption Audit](docs/dashboard-secret-audit.png)

![PCAP Lab](docs/dashboard-pcap-tab.png)

</details>

---

## Features

**Live monitoring**
- Packet capture with Scapy (IPv4, IPv6, ARP, ICMP, TCP, UDP, DNS, HTTP, TLS SNI, Wi-Fi monitor-mode frames)
- Real-time dashboard on port 9000: Bento overview with live throughput chart & protocol mix donut, activity feed, devices, connections, packets, sites/DNS, HTTP, and a dedicated **Secret & Encryption Audit** tab
- **Cleartext secret & encryption hygiene audit (redacted by design):** continuously flags unencrypted HTTP Basic/Bearer/Digest/API-key headers, session cookies, URL/body password fields, common API key/token patterns (AWS, GitHub, GitLab, Slack, Google, SendGrid, npm/PyPI, DB URLs, JWTs, PEM private keys), and legacy cleartext auth (FTP, Telnet, POP3, IMAP, SMTP, LDAP, Redis, SNMP v1/v2c) — **never** storing or displaying raw secrets, with live hygiene grading (`A+`–`F`) and exportable Markdown/JSON reports
- Security alerts: port scans (15+ ports in 60 s), ARP spoofing (IP → MAC changes), cleartext/risky services, with cooldowns so alerts don't flood
- AI traffic summary through a local Ollama model (defaults to `qwen2.5-coder:3b`, with automatic fallback to any installed local Qwen/Ollama model), run without blocking capture
- HTTP and TLS are reassembled from TCP streams, so requests and ClientHellos split across packets are still decoded
- Threat intel: destinations and domains checked against free blocklists (abuse.ch Feodo, Emerging Threats, Spamhaus DROP, CERT.pl)
- Enrichment: MAC vendor (Wireshark OUI database), country and network owner/ASN for public IPs (DB-IP lite)
- History saved to SQLite (alerts, DNS, HTTP, devices, sites), searchable in the **HISTORY** tab and restored after a restart
- Packets that fail to decode are counted (**DECODE ERRORS** card) and logged instead of silently dropped
- Dashboard only fetches new packets each refresh; password-protected when reachable from the network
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
- Also available in the dashboard: **PCAP ANALYSIS** tab with upload/drag-and-drop, a progress bar (analysis runs in the background), search, `.txt` download, recent reports, and an **AI ASSESSMENT** of the report (credential values are never sent to the model)
- Public IPs in the report are labelled with country/ASN, and blocklisted IPs/domains raise HIGH alerts

---

## Install

```bash
git clone https://github.com/z0uz/advanced-packet-monitor.git
cd advanced-packet-monitor
pip3 install -r requirements.txt        # or: pip3 install '.[extras]'  (adds the netmon / pcap-analyzer commands)
python3 advanced_packet_monitor.py --update-intel   # optional: download blocklists + GeoIP/ASN databases (re-run weekly)

# optional but recommended
sudo apt install tshark tcpdump      # richer packet decode, BPF filtering
# optional: AI analysis
curl -fsSL https://ollama.com/install.sh | sh && ollama serve
```

Requires Python 3.9+ (tested on 3.10-3.13). Live capture needs root; PCAP analysis does not.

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

Open **http://localhost:9000**. To open it from another device, start with `--host 0.0.0.0` and log in as `admin` with the password printed at startup (or the one you set).

**Docker** (live capture needs host networking and raw-socket capabilities):

```bash
docker build -t netmon .
docker run --rm --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN -v netmon-data:/data \
  -e NETMON_PASSWORD=change-me netmon -i wlan0
docker run --rm -v "$PWD":/cap netmon --pcap /cap/capture.pcap -o /cap/report.txt   # offline analysis
```

| Option / env var | Description |
|---|---|
| `-i, --interface` | Capture interface |
| `-p, --port` | Dashboard port (default 9000) |
| `--host`, `NETMON_HOST` | Bind address (default `127.0.0.1`, this machine only) |
| `--password`, `NETMON_PASSWORD` | Dashboard password (user `admin`, change with `NETMON_USER`). With a non-local `--host` and no password, a random one is generated and printed at startup |
| `--no-auth`, `NETMON_NO_AUTH=1` | Turn the password off (not recommended) |
| `--update-intel` | Download threat blocklists and GeoIP/ASN databases, then exit |
| `--log-level` | `DEBUG`, `INFO`, `WARNING` (log file: `~/.local/share/netmon/netmon.log`) |
| `NETMON_DATA_DIR` | Data folder: history DB, reports, blocklists, GeoIP (default `~/.local/share/netmon`) |
| `NETMON_PERSIST=0` | Don't save history to SQLite |
| `NETMON_REPORT_TTL_HOURS` | Delete dashboard PCAP reports after this many hours (default 24) |
| `NETMON_GEOIP_DB`, `NETMON_ASN_DB`, `NETMON_BLOCKLIST_DIR` | Use your own MaxMind/DB-IP `.mmdb` files or blocklist folder (any `.txt` with one IP, CIDR or domain per line) |
| `-w, --write FILE` | Append every captured packet to a pcap |
| `--replay FILE` | Feed a pcap into the dashboard instead of sniffing |
| `OLLAMA_URL`, `OLLAMA_MODEL` | AI backend (default `http://localhost:11434`, `qwen2.5-coder:3b`, auto-falls back to installed Qwen/Ollama models) |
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
| `GET /api/full-stats` | Everything the dashboard shows (`?since=<packet id>` returns only newer packets) |
| `GET /api/ai-analysis` | Latest AI summary |
| `GET /api/packet/<id>` | One captured packet |
| `GET /api/history?type=alerts\|dns\|http\|devices\|sites&q=text` | Search saved history |
| `GET /api/enrich?q=<ip, domain or MAC>` | Country/ASN, vendor and blocklist status |
| `POST /api/pcap/analyze` | Upload a capture (`file` form field; optional `skip`, `sections`, `filter`, `display_filter`, `no_hex`, `max_packets`) → `202` with a job id. Add `?sync=1` to wait and get the report directly |
| `GET /api/pcap/jobs`, `GET /api/pcap/jobs/<id>` | Job list / status and progress |
| `GET /api/pcap/preview/<id>` | First 2 MB of the report plus a JSON summary |
| `GET /api/pcap/report/<id>` | Download a report (`?inline=1` to view); `DELETE` removes it |
| `POST /api/pcap/ai/<id>` | AI threat assessment of a finished report |
| `GET /api/export.pcap` | Download the live capture buffer |
| `POST /api/export/report` | Start a report job for the live capture buffer |
| `GET /api/audit/report` | Download redacted cleartext hygiene &amp; secret-exposure report (`?format=md\|json`) |

All endpoints use the dashboard password when one is set (HTTP Basic auth), e.g. `curl -u admin:PASS -F file=@cap.pcap 'http://host:9000/api/pcap/analyze?sync=1'`.

---

## Project layout

```
advanced_packet_monitor.py   entry point (live monitor, --pcap, --replay, --update-intel)
pcap_analyzer.py             entry point for the standalone PCAP analyzer
netmon/
  cli.py                     command-line options and startup
  capture.py                 sniffing, packet decoding, alerts
  secrets_audit.py           redacted cleartext secret/credential leak audit & hygiene score
  streams.py                 live TCP reassembly for HTTP and TLS
  pcap_analyzer.py           raw-text PCAP report engine
  jobs.py                    background PCAP jobs, progress, report cleanup
  web.py                     Flask dashboard + API, auth
  store.py                   SQLite history
  enrich.py                  MAC vendors, GeoIP/ASN, threat blocklists
  ai.py                      Ollama analysis (live + PCAP reports)
  config.py                  settings from environment variables
  templates/                 dashboard and packet detail pages
tests/                       pytest suite (run: pip install -r requirements-dev.txt && pytest)
samples/demo.pcap            synthetic demo capture
*.sh                         start / status scripts
SECURITY.md                  legal and privacy notes
```

---

## Security notes

- The dashboard listens on `127.0.0.1` by default. When bound to the network it requires a password, rejects cross-site form posts, and sends no-cache/anti-framing headers. Use it over a trusted network or behind HTTPS, since Basic auth is not encrypted on its own.
- History (`netmon.db`) and reports are stored in `~/.local/share/netmon` with owner-only permissions where possible. Delete that folder to wipe them.
- Reports show captured passwords and tokens in cleartext on purpose. Treat reports and captures as sensitive; `.gitignore` excludes them.
