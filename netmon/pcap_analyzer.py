#!/usr/bin/env python3
"""
PCAP Analyzer - dumps everything inside a pcap/pcapng file as raw text.

Sections: file info, protocol hierarchy, conversations, endpoints, DNS, HTTP,
TLS (SNI/JA3), cleartext credentials, IOCs, alerts, tshark statistics,
reassembled TCP/UDP streams and a full per-packet decode with hex dump.

Usage:
    python3 pcap_analyzer.py capture.pcap                 # print to terminal
    python3 pcap_analyzer.py capture.pcap -o report.txt   # save to file
    python3 pcap_analyzer.py capture.pcap --filter "tcp port 80" --skip packets
"""

import argparse
import base64
import hashlib
import ipaddress
import logging
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import parse_qsl, urlsplit

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether, PcapReader  # noqa: E402

try:
    from netmon import enrich
except ImportError:  # running the file on its own outside the package
    enrich = None
from scapy.layers.inet6 import IPv6  # noqa: E402

try:
    from scapy.layers.snmp import SNMP
except Exception:
    SNMP = None
try:
    import brotli
except Exception:
    brotli = None


ALL_SECTIONS = [
    'info', 'hierarchy', 'conversations', 'endpoints', 'dns', 'http', 'tls',
    'credentials', 'iocs', 'alerts', 'tshark', 'streams', 'packets',
]

PORT_NAMES = {
    20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET', 25: 'SMTP', 53: 'DNS',
    67: 'DHCP', 68: 'DHCP', 69: 'TFTP', 80: 'HTTP', 88: 'KERBEROS', 110: 'POP3',
    123: 'NTP', 135: 'MSRPC', 137: 'NETBIOS-NS', 138: 'NETBIOS-DGM', 139: 'NETBIOS-SSN',
    143: 'IMAP', 161: 'SNMP', 162: 'SNMP-TRAP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB',
    465: 'SMTPS', 500: 'IKE', 514: 'SYSLOG', 587: 'SMTP-SUB', 636: 'LDAPS', 853: 'DoT',
    993: 'IMAPS', 995: 'POP3S', 1194: 'OPENVPN', 1433: 'MSSQL', 1900: 'SSDP',
    3306: 'MYSQL', 3389: 'RDP', 4500: 'IPSEC-NAT', 5060: 'SIP', 5353: 'MDNS',
    5432: 'POSTGRES', 5900: 'VNC', 6379: 'REDIS', 8080: 'HTTP-ALT', 8443: 'HTTPS-ALT',
    11211: 'MEMCACHED', 27017: 'MONGODB', 51820: 'WIREGUARD',
}

CLEARTEXT_PORTS = {21: 'FTP', 23: 'Telnet', 25: 'SMTP', 80: 'HTTP', 110: 'POP3',
                   143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 513: 'rlogin', 514: 'rsh'}

TLS_VERSIONS = {0x0300: 'SSL3.0', 0x0301: 'TLS1.0', 0x0302: 'TLS1.1', 0x0303: 'TLS1.2', 0x0304: 'TLS1.3'}
TLS_CONTENT = {20: 'ChangeCipherSpec', 21: 'Alert', 22: 'Handshake', 23: 'ApplicationData', 24: 'Heartbeat'}
TLS_HANDSHAKE = {0: 'HelloRequest', 1: 'ClientHello', 2: 'ServerHello', 4: 'NewSessionTicket',
                 8: 'EncryptedExtensions', 11: 'Certificate', 12: 'ServerKeyExchange',
                 13: 'CertificateRequest', 14: 'ServerHelloDone', 15: 'CertificateVerify',
                 16: 'ClientKeyExchange', 20: 'Finished'}
TLS_CIPHERS = {
    0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384',
    0x1303: 'TLS_CHACHA20_POLY1305_SHA256', 0xc02b: 'ECDHE_ECDSA_AES_128_GCM_SHA256',
    0xc02c: 'ECDHE_ECDSA_AES_256_GCM_SHA384', 0xc02f: 'ECDHE_RSA_AES_128_GCM_SHA256',
    0xc030: 'ECDHE_RSA_AES_256_GCM_SHA384', 0xcca8: 'ECDHE_RSA_CHACHA20_POLY1305',
    0xcca9: 'ECDHE_ECDSA_CHACHA20_POLY1305', 0xc013: 'ECDHE_RSA_AES_128_CBC_SHA',
    0xc014: 'ECDHE_RSA_AES_256_CBC_SHA', 0x009c: 'RSA_AES_128_GCM_SHA256',
    0x009d: 'RSA_AES_256_GCM_SHA384', 0x002f: 'RSA_AES_128_CBC_SHA',
    0x0035: 'RSA_AES_256_CBC_SHA', 0x000a: 'RSA_3DES_EDE_CBC_SHA', 0x0005: 'RSA_RC4_128_SHA',
}

HTTP_METHODS = (b'GET', b'POST', b'PUT', b'DELETE', b'HEAD', b'OPTIONS', b'PATCH',
                b'CONNECT', b'TRACE', b'PROPFIND', b'PROPPATCH', b'MKCOL', b'COPY', b'MOVE')
HTTP_REQ_RE = re.compile(rb'^(?:' + b'|'.join(HTTP_METHODS) + rb') \S+ HTTP/\d\.\d\r?\n')
URL_RE = re.compile(r'https?://[^\s"\'<>\\^`{|}]{3,}', re.I)
EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b')
SECRET_PARAM_RE = re.compile(r'(pass|pwd|passwd|user|login|email|token|secret|api[_-]?key|auth|session)', re.I)
NON_TEXT_RE = re.compile(r'[^\n\t\x20-\x7e]')

SEP = '=' * 110
SUB = '-' * 110


# ----------------------------------------------------------------------------- helpers

def is_grease(v):
    return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)


def fmt_ts(ts):
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec='microseconds')
    except (OverflowError, OSError, ValueError):
        return str(ts)


def fmt_bytes(n):
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.2f} {unit}'
        n /= 1024.0


def to_text(data):
    """Render bytes as readable text; non-printable bytes become '.'."""
    try:
        s = data.decode('utf-8').replace('\r\n', '\n').replace('\r\x00', '\n').replace('\r', '\n')
        return ''.join(c if (c in '\n\t' or c.isprintable()) else '.' for c in s)
    except UnicodeDecodeError:
        return NON_TEXT_RE.sub('.', data.decode('latin-1').replace('\r\n', '\n').replace('\r\x00', '\n').replace('\r', '\n'))


def printable_ratio(data):
    if not data:
        return 1.0
    sample = data[:4096]
    good = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(sample)


def looks_textual(data):
    if not data:
        return True
    try:
        data[:4096].decode('utf-8')
        return printable_ratio(data) > 0.85 or _utf8_ratio(data) > 0.9
    except UnicodeDecodeError:
        return printable_ratio(data) > 0.85


def _utf8_ratio(data):
    s = data[:4096].decode('utf-8', errors='ignore')
    if not s:
        return 0.0
    return sum(1 for c in s if c.isprintable() or c in '\r\n\t') / len(s)


def hexdump(data, limit=0, indent=''):
    lines = []
    end = len(data) if not limit else min(len(data), limit)
    for i in range(0, end, 16):
        chunk = data[i:i + 16]
        hx = ' '.join(f'{b:02x}' for b in chunk)
        hx = hx[:23] + ' ' + hx[23:] if len(chunk) > 8 else hx
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{indent}{i:08x}  {hx:<48}  |{asc}|')
    if limit and len(data) > limit:
        lines.append(f'{indent}... {len(data) - limit} more bytes not shown (raise --max-binary, 0 = unlimited)')
    return '\n'.join(lines)


def entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global and not a.is_multicast
    except ValueError:
        return False


def b64decode_text(s):
    try:
        raw = base64.b64decode(s.strip() + '=' * (-len(s.strip()) % 4), validate=False)
        return raw.decode('utf-8', errors='replace')
    except Exception:
        return None


def strip_telnet(data):
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b != 255:
            out.append(b)
            i += 1
            continue
        if i + 1 >= n:
            break
        cmd = data[i + 1]
        if cmd == 255:
            out.append(255)
            i += 2
        elif cmd in (251, 252, 253, 254):
            i += 3
        elif cmd == 250:
            end = data.find(b'\xff\xf0', i + 2)
            i = n if end == -1 else end + 2
        else:
            i += 2
    return bytes(out)


def table(rows, headers):
    rows = [[str(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = min(max(widths[i], len(c)), 70)
    fmt = '  '.join('{:<%d}' % w for w in widths)
    out = [fmt.format(*headers), fmt.format(*['-' * w for w in widths])]
    for r in rows:
        out.append(fmt.format(*[c if len(c) <= 70 else c[:67] + '...' for c in r]))
    return '\n'.join(out)


# ----------------------------------------------------------------------------- HTTP

def dechunk(data, pos):
    body = bytearray()
    while pos < len(data):
        eol = data.find(b'\r\n', pos)
        if eol == -1:
            break
        size_s = data[pos:eol].split(b';')[0].strip()
        try:
            size = int(size_s, 16)
        except ValueError:
            break
        pos = eol + 2
        if size == 0:
            end = data.find(b'\r\n\r\n', pos - 2)
            return bytes(body), (end + 4 if end != -1 else len(data)), True
        body += data[pos:pos + size]
        pos += size + 2
    return bytes(body), len(data), False


def decode_body(body, encoding):
    enc = (encoding or '').lower().strip()
    if not body or not enc or enc == 'identity':
        return body, None
    try:
        if 'gzip' in enc:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body), 'gzip'
        if 'deflate' in enc:
            try:
                return zlib.decompressobj().decompress(body), 'deflate'
            except zlib.error:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(body), 'deflate'
        if enc == 'br' and brotli:
            return brotli.decompress(body), 'br'
    except Exception as e:
        return body, f'{enc} (decode failed: {e})'
    return body, f'{enc} (not decoded)'


def parse_http(data, is_request, req_methods=None):
    msgs, pos, idx = [], 0, 0
    while pos < len(data) and len(msgs) < 5000:
        while data[pos:pos + 2] == b'\r\n':
            pos += 2
        head_end, sep = data.find(b'\r\n\r\n', pos), 4
        alt = data.find(b'\n\n', pos)
        if head_end == -1 or (alt != -1 and alt < head_end):
            head_end, sep = alt, 2
        if head_end == -1:
            break
        head = data[pos:head_end].decode('latin-1')
        lines = head.replace('\r\n', '\n').split('\n')
        start = lines[0]
        if is_request and not HTTP_REQ_RE.match((start + '\n').encode('latin-1')):
            break
        if not is_request and not start.startswith('HTTP/'):
            break
        headers = []
        for line in lines[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                headers.append((k.strip(), v.strip()))
        h = {k.lower(): v for k, v in headers}
        body_start = head_end + sep
        notes, complete = [], True
        status = None
        if not is_request:
            try:
                status = int(start.split()[1])
            except (IndexError, ValueError):
                status = 0
        method = start.split(' ', 1)[0] if is_request else (req_methods[idx] if req_methods and idx < len(req_methods) else None)
        if not is_request and (100 <= status < 200 or status in (204, 304) or method == 'HEAD'):
            body, end = b'', body_start
        elif 'chunked' in h.get('transfer-encoding', '').lower():
            body, end, complete = dechunk(data, body_start)
            notes.append('chunked')
        elif 'content-length' in h:
            try:
                n = int(h['content-length'])
            except ValueError:
                n = 0
            body, end = data[body_start:body_start + n], body_start + n
            complete = len(body) >= n
        elif is_request:
            body, end = b'', body_start
        else:
            body, end = data[body_start:], len(data)
        if not complete:
            notes.append('incomplete body (capture truncated or packets missing)')
        raw_len = len(body)
        body, enc_note = decode_body(body, h.get('content-encoding'))
        if enc_note:
            notes.append(f'content-encoding: {enc_note}')
        msgs.append({'start': start, 'headers': headers, 'h': h, 'body': body, 'raw_len': raw_len,
                     'notes': notes, 'method': method, 'status': status})
        pos = end
        idx += 1
    return msgs


# ----------------------------------------------------------------------------- TLS

def tls_records(data, limit=500):
    recs, pos = [], 0
    while pos + 5 <= len(data) and len(recs) < limit:
        ctype, ver, ln = data[pos], struct.unpack('!H', data[pos + 1:pos + 3])[0], struct.unpack('!H', data[pos + 3:pos + 5])[0]
        if ctype not in TLS_CONTENT or (ver >> 8) != 3:
            break
        frag = data[pos + 5:pos + 5 + ln]
        hs = TLS_HANDSHAKE.get(frag[0], f'type {frag[0]}') if ctype == 22 and frag else None
        recs.append((ctype, ver, ln, hs, frag))
        pos += 5 + ln
    return recs


def parse_hello(data):
    """Parse a ClientHello/ServerHello from the start of a TLS stream."""
    recs = tls_records(data, limit=10)
    hs = b''.join(r[4] for r in recs if r[0] == 22)
    if len(hs) < 4 or hs[0] not in (1, 2):
        return None
    kind = hs[0]
    body = hs[4:4 + struct.unpack('!I', b'\x00' + hs[1:4])[0]]
    try:
        p = 0
        version = struct.unpack('!H', body[p:p + 2])[0]
        p += 34
        sid_len = body[p]
        p += 1 + sid_len
        info = {'type': 'ClientHello' if kind == 1 else 'ServerHello', 'version': version, 'ciphers': [],
                'extensions': [], 'groups': [], 'point_formats': [], 'sni': None, 'alpn': [], 'supported_versions': []}
        if kind == 1:
            cl = struct.unpack('!H', body[p:p + 2])[0]
            p += 2
            info['ciphers'] = [struct.unpack('!H', body[i:i + 2])[0] for i in range(p, p + cl, 2)]
            p += cl
            p += 1 + body[p]
        else:
            info['ciphers'] = [struct.unpack('!H', body[p:p + 2])[0]]
            p += 3
        if p + 2 <= len(body):
            el = struct.unpack('!H', body[p:p + 2])[0]
            p += 2
            end = min(p + el, len(body))
            while p + 4 <= end:
                et, ln = struct.unpack('!HH', body[p:p + 4])
                ed = body[p + 4:p + 4 + ln]
                info['extensions'].append(et)
                if et == 0 and len(ed) > 5:
                    nl = struct.unpack('!H', ed[3:5])[0]
                    info['sni'] = ed[5:5 + nl].decode('utf-8', errors='replace')
                elif et == 10 and len(ed) >= 2:
                    info['groups'] = [struct.unpack('!H', ed[i:i + 2])[0] for i in range(2, 2 + struct.unpack('!H', ed[:2])[0], 2)]
                elif et == 11 and ed:
                    info['point_formats'] = list(ed[1:1 + ed[0]])
                elif et == 16 and len(ed) >= 2:
                    q = 2
                    while q < len(ed):
                        info['alpn'].append(ed[q + 1:q + 1 + ed[q]].decode('latin-1'))
                        q += 1 + ed[q]
                elif et == 43:
                    if kind == 1 and ed:
                        info['supported_versions'] = [struct.unpack('!H', ed[i:i + 2])[0] for i in range(1, 1 + ed[0], 2)]
                    elif len(ed) == 2:
                        info['supported_versions'] = [struct.unpack('!H', ed)[0]]
                p += 4 + ln
    except (IndexError, struct.error):
        return None
    dash = lambda xs: '-'.join(str(x) for x in xs if not is_grease(x))  # noqa: E731
    if kind == 1:
        s = f"{info['version']},{dash(info['ciphers'])},{dash(info['extensions'])},{dash(info['groups'])},{dash(info['point_formats'])}"
        info['ja3'], info['ja3_hash'] = s, hashlib.md5(s.encode()).hexdigest()
    else:
        s = f"{info['version']},{info['ciphers'][0]},{dash(info['extensions'])}"
        info['ja3s'], info['ja3s_hash'] = s, hashlib.md5(s.encode()).hexdigest()
    return info


def tls_ver_name(v):
    return TLS_VERSIONS.get(v, hex(v))


# ----------------------------------------------------------------------------- flows

class Flow:
    def __init__(self, idx, proto, client, server, ts):
        self.idx, self.proto, self.client, self.server = idx, proto, client, server
        self.first_ts = self.last_ts = ts
        self.pkts = {'c2s': 0, 's2c': 0}
        self.bytes = {'c2s': 0, 's2c': 0}
        self.payload = {'c2s': 0, 's2c': 0}
        self.stored = {'c2s': 0, 's2c': 0}
        self.truncated = {'c2s': False, 's2c': False}
        self.segs = {'c2s': [], 's2c': []}
        self.isn = {'c2s': None, 's2c': None}
        self.flags = Counter()
        self._data = None
        self.app = None

    def direction(self, src):
        return 'c2s' if src == self.client else 's2c'

    def chunks(self, d):
        """Ordered, de-duplicated payload chunks [(ts, bytes|None-gap, frame, gap_len)]."""
        segs = self.segs[d]
        if self.proto == 'UDP':
            return [(ts, data, fr, 0) for _seq, data, ts, fr in segs]
        if not segs:
            return []
        base = self.isn[d] if self.isn[d] is not None else segs[0][0]
        rel = []
        for seq, data, ts, fr in segs:
            r = (seq - base) & 0xffffffff
            if r > 0x80000000:
                r -= 0x100000000
            rel.append((r, ts, data, fr))
        rel.sort(key=lambda x: (x[0], x[1]))
        out, expected, last_ts = [], None, None
        for r, ts, data, fr in rel:
            if expected is None:
                expected = r if self.isn[d] is None or r < 0 else 0
            end = r + len(data)
            if end <= expected:
                continue
            if r < expected:
                data, r = data[expected - r:], expected
            ts = ts if last_ts is None else max(ts, last_ts)
            last_ts = ts
            if r > expected:
                out.append((ts, None, fr, r - expected))
            out.append((ts, data, fr, 0))
            expected = end
        return out

    def data(self, d):
        if self._data is None:
            self._data = {k: b''.join(c[1] for c in self.chunks(k) if c[1]) for k in ('c2s', 's2c')}
        return self._data[d]


# ----------------------------------------------------------------------------- analyzer

class PcapAnalyzer:
    def __init__(self, path, out, sections=None, engine='auto', max_stream_bytes=10 * 1024 * 1024,
                 max_binary=2048, hex_in_packets=True, display_filter=None, max_packets=0,
                 extract_dir=None, original_path=None, progress=None):
        self.path = path
        self.progress = progress or (lambda pct, msg: None)
        self.original_path = original_path or path
        self.out = out
        self.sections = sections or list(ALL_SECTIONS)
        self.engine = engine
        self.max_stream_bytes = max_stream_bytes
        self.max_binary = max_binary
        self.hex_in_packets = hex_in_packets
        self.display_filter = display_filter
        self.max_packets = max_packets
        self.extract_dir = extract_dir
        self.tshark = shutil.which('tshark')

        self.count = 0
        self.total_bytes = 0
        self.first_ts = self.last_ts = None
        self.linktype = None
        self.layer_chains = Counter()
        self.layers = Counter()
        self.app_protos = Counter()
        self.endpoints = defaultdict(lambda: {'tx_p': 0, 'tx_b': 0, 'rx_p': 0, 'rx_b': 0, 'macs': set(), 'ports': set()})
        self.ip_names = defaultdict(set)
        self.conversations = {}
        self.flows = {}
        self.flow_list = []
        self.dns_records = []
        self.arp_map = defaultdict(set)
        self.arp_events = []
        self.syn_targets = defaultdict(set)
        self.sweep_targets = defaultdict(set)
        self.icmp_types = Counter()
        self.rst_count = 0
        self.snmp_creds = []
        self.udp_texts = []
        self.malformed = 0

    # -- output
    def w(self, s=''):
        self.out.write(s + '\n')

    def section(self, title):
        self.w()
        self.w(SEP)
        self.w(f'  {title}')
        self.w(SEP)

    # -- pass 1
    def collect(self):
        size = os.path.getsize(self.path) or 1
        with PcapReader(self.path) as reader:
            self.linktype = getattr(reader, 'linktype', None)
            fh = getattr(reader, 'f', None)
            for pkt in reader:
                self.count += 1
                if self.count % 2000 == 0:
                    try:
                        pos = fh.tell() if fh else 0
                    except (OSError, ValueError):
                        pos = 0
                    self.progress(min(40.0, 40.0 * pos / size), f'reading packets ({self.count})')
                if self.max_packets and self.count > self.max_packets:
                    self.count -= 1
                    break
                try:
                    self._collect_packet(pkt, self.count)
                except Exception:
                    self.malformed += 1

    def _collect_packet(self, pkt, fno):
        ts = float(pkt.time)
        size = getattr(pkt, 'wirelen', None) or len(pkt)
        self.total_bytes += size
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        names = [l.__name__ for l in pkt.layers()]
        self.layer_chains[' / '.join(names)] += 1
        for n in set(names):
            self.layers[n] += 1

        if pkt.haslayer(ARP):
            a = pkt[ARP]
            if a.op == 2:
                self.arp_map[a.psrc].add(a.hwsrc)
            if a.psrc == a.pdst:
                self.arp_events.append((fno, f'Gratuitous ARP: {a.psrc} is-at {a.hwsrc}'))

        ipl = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ipl is None:
            self.app_protos[names[1] if len(names) > 1 else names[0]] += 1
            return
        src, dst = ipl.src, ipl.dst
        mac = pkt[Ether].src if pkt.haslayer(Ether) else None
        e = self.endpoints[src]
        e['tx_p'] += 1
        e['tx_b'] += size
        if mac:
            e['macs'].add(mac)
        r = self.endpoints[dst]
        r['rx_p'] += 1
        r['rx_b'] += size

        l4 = pkt.getlayer(TCP) or pkt.getlayer(UDP)
        proto = 'TCP' if pkt.haslayer(TCP) else 'UDP' if pkt.haslayer(UDP) else None
        if proto is None:
            pname = 'ICMP' if pkt.haslayer(ICMP) else (names[names.index(ipl.__class__.__name__) + 1]
                                                       if names.index(ipl.__class__.__name__) + 1 < len(names) else 'IP')
            self.app_protos[pname] += 1
            if pkt.haslayer(ICMP):
                ic = pkt[ICMP]
                self.icmp_types[(ic.type, ic.code)] += 1
                if ic.type == 8:
                    self.sweep_targets[(src, 'ICMP')].add(dst)
            ckey = (pname, src, dst) if src <= dst else (pname, dst, src)
            c = self.conversations.setdefault(ckey, {'pkts': 0, 'bytes': 0, 'first': ts, 'last': ts})
            c['pkts'] += 1
            c['bytes'] += size
            c['last'] = ts
            return

        sport, dport = l4.sport, l4.dport
        e['ports'].add(sport)
        r['ports'].add(dport)
        key = (proto,) + tuple(sorted([(src, sport), (dst, dport)]))
        flow = self.flows.get(key)
        if flow is None:
            client, server = (src, sport), (dst, dport)
            if proto == 'TCP':
                fl = pkt[TCP].flags
                if fl & 0x12 == 0x12:
                    client, server = server, client
                elif not fl & 0x02 and self._is_server_port(sport) and not self._is_server_port(dport):
                    client, server = server, client
            elif self._is_server_port(sport) and not self._is_server_port(dport):
                client, server = server, client
            flow = Flow(len(self.flow_list), proto, client, server, ts)
            self.flows[key] = flow
            self.flow_list.append(flow)
        d = flow.direction((src, sport))
        flow.last_ts = max(flow.last_ts, ts)
        flow.pkts[d] += 1
        flow.bytes[d] += size

        payload = bytes(l4.payload) if proto == 'UDP' else bytes(pkt[TCP].payload)
        if proto == 'TCP':
            t = pkt[TCP]
            fl = int(t.flags)
            if fl & 0x02:
                flow.flags['SYN'] += 1
                flow.isn[d] = (t.seq + 1) & 0xffffffff
                if not fl & 0x10:
                    self.syn_targets[(src, dst)].add(dport)
                    self.sweep_targets[(src, dport)].add(dst)
            if fl & 0x01:
                flow.flags['FIN'] += 1
            if fl & 0x04:
                flow.flags['RST'] += 1
                self.rst_count += 1
            # strip Ethernet padding beyond IP payload
            if pkt.haslayer(IP) and pkt[IP].len:
                hl = pkt[IP].ihl * 4 + t.dataofs * 4
                payload = payload[:max(pkt[IP].len - hl, 0)]
        if payload:
            flow.payload[d] += len(payload)
            if self.max_stream_bytes and flow.stored[d] >= self.max_stream_bytes:
                flow.truncated[d] = True
            else:
                seq = pkt[TCP].seq if proto == 'TCP' else 0
                flow.segs[d].append((seq, payload, ts, fno))
                flow.stored[d] += len(payload)

        if pkt.haslayer(DNS):
            self._collect_dns(pkt[DNS], fno, ts, src, dst)
        if SNMP is not None and pkt.haslayer(SNMP):
            try:
                comm = pkt[SNMP].community.val
                comm = comm.decode('latin-1') if isinstance(comm, bytes) else str(comm)
                self.snmp_creds.append((fno, f'{src} -> {dst}:{dport}', comm))
            except Exception:
                pass

    @staticmethod
    def _is_server_port(p):
        return p in PORT_NAMES or p < 1024

    def _collect_dns(self, dns, fno, ts, src, dst):
        qname = qtype = ''
        if dns.qd:
            q = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
            qname = q.qname.decode('utf-8', errors='replace') if isinstance(q.qname, bytes) else str(q.qname)
            qtype = q.sprintf('%qtype%')
        answers = []
        for sect in ('an', 'ns', 'ar'):
            rrs = getattr(dns, sect)
            items = rrs if isinstance(rrs, list) else []
            if not isinstance(rrs, list):
                rr, n = rrs, 0
                while rr is not None and n < 100 and rr.__class__.__name__.startswith('DNSRR'):
                    items.append(rr)
                    rr = rr.payload if rr.payload.__class__.__name__.startswith('DNSRR') else None
                    n += 1
            for rr in items:
                name = rr.rrname.decode('utf-8', errors='replace') if isinstance(getattr(rr, 'rrname', b''), bytes) else str(rr.rrname)
                rtype = rr.sprintf('%type%')
                if hasattr(rr, 'rdata'):
                    rd = rr.rdata
                    if isinstance(rd, bytes):
                        rd = rd.decode('utf-8', errors='replace')
                    elif isinstance(rd, list):
                        rd = ' '.join(x.decode('utf-8', errors='replace') if isinstance(x, bytes) else str(x) for x in rd)
                    rd = str(rd)
                else:
                    rd = rr.summary()
                answers.append((sect, name, rtype, getattr(rr, 'ttl', ''), rd))
                if rtype in ('A', 'AAAA') and sect == 'an':
                    self.ip_names[rd].add(name.rstrip('.'))
        self.dns_records.append({'frame': fno, 'ts': ts, 'src': src, 'dst': dst, 'id': dns.id,
                                 'qr': 'response' if dns.qr else 'query', 'rcode': dns.sprintf('%rcode%'),
                                 'qname': qname, 'qtype': qtype, 'answers': answers})

    # -- per-flow post processing
    def post_process(self):
        self.http_msgs = {}
        self.tls_info = {}
        self.creds = []
        for f in self.flow_list:
            c, s = f.data('c2s'), f.data('s2c')
            if f.proto == 'UDP':
                f.app = self._udp_app(f)
                for _ts, data, fr, _g in f.chunks('c2s') + f.chunks('s2c'):
                    if data and looks_textual(data):
                        self.udp_texts.append(data)
                continue
            if HTTP_REQ_RE.match(c[:2048]):
                f.app = 'HTTP'
                reqs = parse_http(c, True)
                resps = parse_http(s, False, [m['method'] for m in reqs])
                self.http_msgs[f.idx] = (reqs, resps)
                for m in reqs:
                    host = m['h'].get('host')
                    if host:
                        self.ip_names[f.server[0]].add(host.split(':')[0])
                self._http_creds(f, reqs)
            elif c[:1] == b'\x16' and c[1:2] == b'\x03' or s[:1] == b'\x16' and s[1:2] == b'\x03':
                f.app = 'TLS'
                ch, sh = parse_hello(c), parse_hello(s)
                self.tls_info[f.idx] = (ch, sh)
                if ch and ch['sni']:
                    self.ip_names[f.server[0]].add(ch['sni'])
            elif c[:4] == b'SSH-' or s[:4] == b'SSH-':
                f.app = 'SSH'
            else:
                f.app = PORT_NAMES.get(f.server[1]) or PORT_NAMES.get(f.client[1]) or 'TCP'
            self._line_creds(f, c, s)
        if self.extract_dir:
            self._extract_http_objects()

    def _udp_app(self, f):
        for p in (f.server[1], f.client[1]):
            if p in PORT_NAMES:
                return PORT_NAMES[p]
        if f.server[1] in range(16384, 32768):
            return 'RTP?'
        return 'UDP'

    def _add_cred(self, f, proto, kind, value):
        self.creds.append((f.idx, proto, f'{f.client[0]}:{f.client[1]} -> {f.server[0]}:{f.server[1]}', kind, value))

    def _http_creds(self, f, reqs):
        for m in reqs:
            h = m['h']
            for hdr in ('authorization', 'proxy-authorization'):
                v = h.get(hdr)
                if not v:
                    continue
                scheme, _, val = v.partition(' ')
                if scheme.lower() == 'basic':
                    self._add_cred(f, 'HTTP', f'{hdr.title()} Basic (decoded)', b64decode_text(val))
                else:
                    self._add_cred(f, 'HTTP', f'{hdr.title()} {scheme}', val)
            if h.get('cookie'):
                self._add_cred(f, 'HTTP', 'Cookie', h['cookie'])
            target = m['start'].split(' ')[1] if ' ' in m['start'] else ''
            params = parse_qsl(urlsplit(target).query, keep_blank_values=True)
            ctype = h.get('content-type', '')
            if m['body'] and 'x-www-form-urlencoded' in ctype:
                params += parse_qsl(m['body'].decode('latin-1'), keep_blank_values=True)
            elif m['body'] and 'json' in ctype:
                for k, v in re.findall(r'"([^"]+)"\s*:\s*"([^"]*)"', m['body'].decode('utf-8', 'replace')):
                    params.append((k, v))
            for k, v in params:
                if SECRET_PARAM_RE.search(k):
                    self._add_cred(f, 'HTTP', f'{m["start"].split(" ")[0]} param "{k}"', v)

    def _line_creds(self, f, c, s):
        port = f.server[1]
        if port == 23 or (c[:1] == b'\xff' or s[:1] == b'\xff'):
            typed = to_text(strip_telnet(c)).strip()
            if typed:
                self._add_cred(f, 'Telnet', 'typed input (client keystrokes)', typed[:2000])
            return
        text = c.decode('latin-1')
        lines = [ln.strip('\r') for ln in text.split('\n')]
        proto = {21: 'FTP', 110: 'POP3', 143: 'IMAP', 25: 'SMTP', 587: 'SMTP', 2525: 'SMTP'}.get(port, PORT_NAMES.get(port, 'TCP'))
        pending = None
        for i, ln in enumerate(lines):
            up = ln.upper()
            if up.startswith('USER ') or up.startswith('PASS ') or up.startswith('APOP '):
                self._add_cred(f, proto, ln.split(' ', 1)[0].upper(), ln.split(' ', 1)[1])
            m = re.match(r'^\S+ LOGIN (\S+) (\S+)', ln, re.I)
            if m:
                self._add_cred(f, 'IMAP', 'LOGIN', f'user={m.group(1)} pass={m.group(2)}')
            m = re.match(r'^(?:\S+ )?AUTH(?:ENTICATE)? PLAIN ?(\S*)', ln, re.I)
            if m:
                val = m.group(1) or (lines[i + 1] if i + 1 < len(lines) else '')
                dec = b64decode_text(val)
                if dec:
                    parts = dec.split('\x00')
                    self._add_cred(f, proto, 'AUTH PLAIN (decoded)', ' / '.join(p for p in parts if p))
            if re.match(r'^(?:\S+ )?AUTH(?:ENTICATE)? LOGIN', ln, re.I):
                pending = 2
                first = ln.split()[-1]
                if first.upper() != 'LOGIN':
                    self._add_cred(f, proto, 'AUTH LOGIN user (decoded)', b64decode_text(first))
                    pending = 1
                continue
            if pending and ln:
                self._add_cred(f, proto, 'AUTH LOGIN ' + ('user' if pending == 2 else 'pass') + ' (decoded)', b64decode_text(ln))
                pending -= 1

    def _extract_http_objects(self):
        os.makedirs(self.extract_dir, exist_ok=True)
        self.extracted = []
        for idx, (reqs, resps) in self.http_msgs.items():
            for n, m in enumerate(reqs + resps):
                if not m['body']:
                    continue
                path = m['start'].split(' ')[1] if m['status'] is None else (reqs[n - len(reqs)]['start'].split(' ')[1] if n - len(reqs) < len(reqs) else 'body')
                base = os.path.basename(urlsplit(path).path) or 'index'
                base = re.sub(r'[^A-Za-z0-9._-]', '_', base)[:80]
                kind = 'req' if m['status'] is None else 'resp'
                fname = os.path.join(self.extract_dir, f'stream{idx}_{kind}{n}_{base}')
                with open(fname, 'wb') as fh:
                    fh.write(m['body'])
                self.extracted.append((fname, len(m['body'])))

    # -- report sections
    def write_info(self):
        self.section('FILE INFORMATION')
        st = os.stat(self.path)
        sha, md5 = hashlib.sha256(), hashlib.md5()
        with open(self.path, 'rb') as fh:
            magic = fh.read(4)
            fh.seek(0)
            for blk in iter(lambda: fh.read(1 << 20), b''):
                sha.update(blk)
                md5.update(blk)
        fmt = 'pcapng' if magic == b'\x0a\x0d\x0d\x0a' else 'pcap' if magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 'unknown'
        dur = (self.last_ts - self.first_ts) if self.count else 0
        rows = [
            ('File', self.original_path), ('Size', f'{st.st_size} bytes ({fmt_bytes(st.st_size)})'),
            ('Format', fmt), ('Link type', self.linktype), ('SHA-256', sha.hexdigest()), ('MD5', md5.hexdigest()),
            ('Packets', self.count), ('Total bytes on wire', f'{self.total_bytes} ({fmt_bytes(self.total_bytes)})'),
            ('First packet', fmt_ts(self.first_ts) if self.count else '-'),
            ('Last packet', fmt_ts(self.last_ts) if self.count else '-'),
            ('Duration', f'{dur:.6f} s'),
            ('Avg packets/s', f'{self.count / dur:.2f}' if dur else '-'),
            ('Avg bit rate', f'{self.total_bytes * 8 / dur:.0f} bit/s' if dur else '-'),
            ('Avg packet size', f'{self.total_bytes / self.count:.1f} bytes' if self.count else '-'),
            ('TCP streams', sum(1 for f in self.flow_list if f.proto == 'TCP')),
            ('UDP streams', sum(1 for f in self.flow_list if f.proto == 'UDP')),
            ('Undecodable packets', self.malformed),
            ('Report generated', datetime.now().astimezone().isoformat(timespec='seconds')),
        ]
        if self.max_packets:
            rows.append(('Note', f'analysis limited to first {self.max_packets} packets (--max-packets)'))
        for k, v in rows:
            self.w(f'{k:<22}: {v}')

    def write_hierarchy(self):
        self.section('PROTOCOL HIERARCHY')
        self.w('Layers (packets containing each layer):')
        self.w(table([(n, c, f'{c * 100 / max(self.count, 1):.1f}%') for n, c in self.layers.most_common()],
                     ['Layer', 'Packets', 'Share']))
        self.w()
        self.w('Full layer stacks:')
        self.w(table([(n, c) for n, c in self.layer_chains.most_common()], ['Stack', 'Packets']))
        self.w()
        apps = Counter(self.app_protos)
        for f in self.flow_list:
            apps[f.app or f.proto] += f.pkts['c2s'] + f.pkts['s2c']
        self.w('Application protocols (by flow, detected from content or port):')
        self.w(table([(n, c) for n, c in apps.most_common()], ['Protocol', 'Packets']))

    def write_conversations(self):
        self.section(f'CONVERSATIONS ({len(self.flow_list)} TCP/UDP streams, {len(self.conversations)} other)')
        rows = []
        for f in self.flow_list:
            extra = ''
            if f.idx in self.tls_info and self.tls_info[f.idx][0] and self.tls_info[f.idx][0]['sni']:
                extra = 'SNI=' + self.tls_info[f.idx][0]['sni']
            elif f.idx in self.http_msgs and self.http_msgs[f.idx][0]:
                extra = 'Host=' + self.http_msgs[f.idx][0][0]['h'].get('host', '?')
            fl = ' '.join(f'{k}:{v}' for k, v in sorted(f.flags.items()))
            rows.append((f.idx, f.proto, f.app, f'{f.client[0]}:{f.client[1]}', f'{f.server[0]}:{f.server[1]}',
                         f"{f.pkts['c2s']}/{f.pkts['s2c']}", f"{fmt_bytes(f.bytes['c2s'])}/{fmt_bytes(f.bytes['s2c'])}",
                         f'{f.last_ts - f.first_ts:.3f}s', fl, extra))
        self.w(table(rows, ['Stream', 'Proto', 'App', 'Client', 'Server', 'Pkts c>s/s>c', 'Bytes c>s/s>c', 'Duration', 'TCP flags', 'Info']))
        if self.conversations:
            self.w()
            self.w(table([(k[0], k[1], k[2], v['pkts'], fmt_bytes(v['bytes']), f"{v['last'] - v['first']:.3f}s")
                          for k, v in sorted(self.conversations.items(), key=lambda x: -x[1]['bytes'])],
                         ['Proto', 'Address A', 'Address B', 'Packets', 'Bytes', 'Duration']))

    def write_endpoints(self):
        self.section(f'ENDPOINTS ({len(self.endpoints)} IP addresses)')
        rows = []
        for ip, e in sorted(self.endpoints.items(), key=lambda x: -(x[1]['tx_b'] + x[1]['rx_b'])):
            rows.append((ip, 'public' if is_public_ip(ip) else 'private/local', e['tx_p'], fmt_bytes(e['tx_b']), e['rx_p'],
                         fmt_bytes(e['rx_b']), ','.join(sorted(e['macs'])) or '-', ','.join(sorted(self.ip_names.get(ip, []))) or '-'))
        self.w(table(rows, ['IP', 'Scope', 'Tx pkts', 'Tx bytes', 'Rx pkts', 'Rx bytes', 'MAC(s)', 'Names (DNS/SNI/Host)']))

    def write_dns(self):
        self.section(f'DNS ({len(self.dns_records)} messages)')
        if not self.dns_records:
            self.w('No DNS traffic.')
            return
        for r in self.dns_records:
            self.w(f"[frame {r['frame']}] {fmt_ts(r['ts'])}  {r['src']} -> {r['dst']}  id=0x{r['id']:04x}  "
                   f"{r['qr'].upper()}  {r['qname']} {r['qtype']}" + (f"  rcode={r['rcode']}" if r['qr'] == 'response' else ''))
            for sect, name, rtype, ttl, rd in r['answers']:
                self.w(f'        {sect.upper():<3} {name} {rtype} ttl={ttl} -> {rd}')
        self.w()
        self.w('Unique queried names:')
        qn = Counter(r['qname'] for r in self.dns_records if r['qr'] == 'query')
        self.w(table([(n, c) for n, c in qn.most_common()], ['Name', 'Queries']))

    def write_http(self):
        total = sum(len(r) + len(s) for r, s in self.http_msgs.values())
        self.section(f'HTTP ({total} messages in {len(self.http_msgs)} streams)')
        if not self.http_msgs:
            self.w('No cleartext HTTP found.')
            return
        for idx, (reqs, resps) in self.http_msgs.items():
            f = self.flow_list[idx]
            self.w(f'Stream {idx}: {f.client[0]}:{f.client[1]} -> {f.server[0]}:{f.server[1]}')
            for i in range(max(len(reqs), len(resps))):
                if i < len(reqs):
                    m = reqs[i]
                    host = m['h'].get('host', f.server[0])
                    target = m['start'].split(' ')[1] if ' ' in m['start'] else ''
                    url = target if target.startswith('http') else f'http://{host}{target}'
                    self.w(f"  >> {m['start']}")
                    self.w(f'     URL: {url}')
                    for k, v in m['headers']:
                        self.w(f'     {k}: {v}')
                    if m['body']:
                        self.w(f"     [request body {len(m['body'])} bytes]")
                if i < len(resps):
                    m = resps[i]
                    self.w(f"  << {m['start']}  ({len(m['body'])} body bytes, {m['h'].get('content-type', 'no content-type')})"
                           + (f" [{'; '.join(m['notes'])}]" if m['notes'] else ''))
                    for k, v in m['headers']:
                        self.w(f'     {k}: {v}')
            self.w()
        if getattr(self, 'extracted', None):
            self.w('Extracted HTTP objects:')
            for fname, n in self.extracted:
                self.w(f'  {fname} ({n} bytes)')

    def write_tls(self):
        self.section(f'TLS ({len(self.tls_info)} streams)')
        if not self.tls_info:
            self.w('No TLS handshakes found.')
        for idx, (ch, sh) in self.tls_info.items():
            f = self.flow_list[idx]
            self.w(f'Stream {idx}: {f.client[0]}:{f.client[1]} -> {f.server[0]}:{f.server[1]}')
            if ch:
                self.w(f"  ClientHello  SNI={ch['sni'] or '-'}  ALPN={','.join(ch['alpn']) or '-'}  "
                       f"record_version={tls_ver_name(ch['version'])}  supported_versions="
                       f"{','.join(tls_ver_name(v) for v in ch['supported_versions'] if not is_grease(v)) or '-'}")
                self.w(f"    offered ciphers ({len(ch['ciphers'])}): " +
                       ', '.join(TLS_CIPHERS.get(c, f'0x{c:04x}') for c in ch['ciphers'] if not is_grease(c)))
                self.w(f"    JA3 {ch['ja3_hash']}  ({ch['ja3']})")
            if sh:
                ver = sh['supported_versions'][0] if sh['supported_versions'] else sh['version']
                self.w(f"  ServerHello  version={tls_ver_name(ver)}  cipher={TLS_CIPHERS.get(sh['ciphers'][0], hex(sh['ciphers'][0]))}")
                self.w(f"    JA3S {sh['ja3s_hash']}  ({sh['ja3s']})")
            self.w()
        quic = [f for f in self.flow_list if f.proto == 'UDP' and 443 in (f.server[1], f.client[1])]
        if quic:
            self.w(f'QUIC/HTTP3 (UDP 443) flows: {len(quic)} - encrypted, see tshark decode in PACKETS for SNI.')

    def write_credentials(self):
        self.section('CLEARTEXT CREDENTIALS, TOKENS AND COOKIES')
        rows = list(self.creds)
        for fno, conv, comm in self.snmp_creds:
            rows.append((f'frame {fno}', 'SNMP', conv, 'community', comm))
        if not rows:
            self.w('None found (FTP/Telnet/POP3/IMAP/SMTP/HTTP auth/forms/cookies/SNMP checked).')
            return
        seen = set()
        for idx, proto, conv, kind, value in rows:
            key = (proto, conv, kind, value)
            if key in seen:
                continue
            seen.add(key)
            where = f'stream {idx}' if isinstance(idx, int) else idx
            self.w(f'[{where}] {proto:<6} {conv}  {kind}:')
            for line in str(value).splitlines() or ['']:
                self.w(f'    {line}')

    def compute_iocs(self):
        if getattr(self, '_iocs', None) is not None:
            return self._iocs
        domains = set()
        for r in self.dns_records:
            if r['qname']:
                domains.add(r['qname'].rstrip('.'))
        for names in self.ip_names.values():
            domains |= names
        urls, emails = set(), set()
        for reqs, _resps in self.http_msgs.values():
            for m in reqs:
                target = m['start'].split(' ')[1] if ' ' in m['start'] else ''
                urls.add(target if target.startswith('http') else f"http://{m['h'].get('host', '')}{target}")
        blobs = [f.data(d) for f in self.flow_list if f.app not in ('TLS', 'SSH') for d in ('c2s', 's2c')]
        for idx, (reqs, resps) in self.http_msgs.items():
            blobs += [m['body'] for m in reqs + resps if m['body']]
        blobs += self.udp_texts
        for b in blobs:
            t = b[:2_000_000].decode('latin-1')
            urls.update(u.rstrip('.,);') for u in URL_RE.findall(t))
            emails.update(EMAIL_RE.findall(t))
        ext = sorted(ip for ip in self.endpoints if is_public_ip(ip))
        self._iocs = {'domains': sorted(domains), 'urls': sorted(urls), 'emails': sorted(emails), 'ips': ext}
        return self._iocs

    def write_iocs(self):
        self.section('INDICATORS (domains, URLs, emails, external IPs)')
        i = self.compute_iocs()
        for title, items in (('Domains', i['domains']), ('URLs', i['urls']), ('Email addresses', i['emails']),
                             ('External (public) IPs', i['ips'])):
            self.w(f'{title} ({len(items)}):')
            for i in items:
                geo = enrich.geo_label(i) if enrich and title.startswith('External') else ''
                self.w(f'  {i}  [{geo}]' if geo else f'  {i}')
            self.w()

    def compute_alerts(self):
        if getattr(self, '_alerts', None) is not None:
            return self._alerts
        alerts = []
        for (src, dst), ports in self.syn_targets.items():
            if len(ports) >= 15:
                alerts.append(('HIGH', f'Port scan: {src} sent SYN to {len(ports)} ports on {dst} '
                                       f'(e.g. {", ".join(map(str, sorted(ports)[:15]))})'))
        for (src, port), dsts in self.sweep_targets.items():
            if len(dsts) >= 15:
                what = 'ICMP echo' if port == 'ICMP' else f'TCP/{port}'
                alerts.append(('MEDIUM', f'Host sweep: {src} probed {len(dsts)} hosts via {what}'))
        for ip, macs in self.arp_map.items():
            if len(macs) > 1:
                alerts.append(('HIGH', f'Possible ARP spoofing: {ip} claimed by {len(macs)} MACs: {", ".join(sorted(macs))}'))
        for _fno, msg in self.arp_events[:20]:
            alerts.append(('INFO', msg))
        if self.creds or self.snmp_creds:
            alerts.append(('HIGH', f'{len(self.creds) + len(self.snmp_creds)} cleartext credential/token items found (see CREDENTIALS)'))
        clear = Counter()
        for f in self.flow_list:
            if f.server[1] in CLEARTEXT_PORTS and f.payload['c2s']:
                clear[CLEARTEXT_PORTS[f.server[1]]] += 1
        for name, n in clear.items():
            alerts.append(('LOW', f'Cleartext protocol in use: {name} ({n} streams)'))
        for f in self.flow_list:
            if f.app == 'HTTP' and f.server[1] not in (80, 8080, 8000, 8008, 3128):
                alerts.append(('LOW', f'HTTP on non-standard port {f.server[1]} (stream {f.idx}, {f.server[0]})'))
            if f.app == 'SSH' and f.server[1] != 22:
                alerts.append(('LOW', f'SSH on non-standard port {f.server[1]} (stream {f.idx})'))
            if f.app == 'TLS' and f.server[1] not in (443, 8443, 993, 995, 465, 636, 853, 5061):
                alerts.append(('INFO', f'TLS on unusual port {f.server[1]} (stream {f.idx})'))
            ch = self.tls_info.get(f.idx, (None, None))[0]
            if ch and not ch['sni']:
                alerts.append(('INFO', f'TLS ClientHello without SNI (stream {f.idx} -> {f.server[0]})'))
        base_subs = defaultdict(set)
        for r in self.dns_records:
            q = r['qname'].rstrip('.')
            if not q or r['qr'] != 'query':
                continue
            labels = q.split('.')
            if len(q) > 60 or max(len(l) for l in labels) > 40 or (len(labels[0]) > 20 and entropy(labels[0]) > 4.0):
                alerts.append(('MEDIUM', f'Suspicious DNS name (possible tunneling/DGA): {q} [frame {r["frame"]}]'))
            if len(labels) > 2:
                base_subs['.'.join(labels[-2:])].add(labels[0])
        for base, subs in base_subs.items():
            if len(subs) > 50:
                alerts.append(('MEDIUM', f'{len(subs)} unique subdomains queried under {base} (possible DNS tunneling)'))
        nx = sum(1 for r in self.dns_records if r['qr'] == 'response' and r['rcode'] == 'name-error')
        if nx >= 20:
            alerts.append(('MEDIUM', f'{nx} NXDOMAIN responses (possible DGA malware or misconfiguration)'))
        if self.rst_count >= 50:
            alerts.append(('LOW', f'{self.rst_count} TCP RST packets (failed connections / scanning)'))
        unreachable = sum(c for (t, _c), c in self.icmp_types.items() if t == 3)
        if unreachable >= 20:
            alerts.append(('LOW', f'{unreachable} ICMP destination-unreachable messages'))
        for f in self.flow_list:
            if f.bytes['c2s'] > 50 * 1024 * 1024 and is_public_ip(f.server[0]):
                alerts.append(('MEDIUM', f'Large upload: {fmt_bytes(f.bytes["c2s"])} from {f.client[0]} to {f.server[0]}:{f.server[1]}'))
        if self.malformed:
            alerts.append(('INFO', f'{self.malformed} packets could not be decoded'))
        bl = enrich.blocklist() if enrich else None
        if bl is not None and len(bl):
            iocs = self.compute_iocs()
            for ip in iocs['ips']:
                hit = bl.match_ip(ip)
                if hit:
                    alerts.append(('HIGH', f'Threat intel: {ip} {enrich.geo_label(ip)} is on blocklist {hit}'.replace('  ', ' ')))
            for d in iocs['domains']:
                hit = bl.match_domain(d)
                if hit:
                    alerts.append(('HIGH', f'Threat intel: domain {d} is on blocklist {hit}'))
        order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2, 'INFO': 3}
        self._alerts = sorted(alerts, key=lambda a: order[a[0]])
        return self._alerts

    def summary(self):
        """Compact, credential-redacted overview (used for AI analysis and the JSON API)."""
        dur = (self.last_ts - self.first_ts) if self.first_ts is not None else 0
        top_talkers = sorted(self.endpoints.items(), key=lambda kv: -(kv[1]['tx_b'] + kv[1]['rx_b']))[:10]
        dns_q = Counter(r['qname'].rstrip('.') for r in self.dns_records if r['qr'] == 'query' and r['qname'])
        snis = Counter(ch['sni'] for ch, _sh in getattr(self, 'tls_info', {}).values() if ch and ch.get('sni'))
        iocs = self.compute_iocs()
        return {
            'file': os.path.basename(self.original_path),
            'packets': self.count, 'bytes': self.total_bytes, 'duration_s': round(dur, 3),
            'layers': dict(self.layers.most_common(15)),
            'applications': dict(Counter(f.app or f.proto for f in self.flow_list).most_common(15)),
            'top_talkers': [{'ip': ip, 'bytes': v['tx_b'] + v['rx_b'], 'packets': v['tx_p'] + v['rx_p']}
                            for ip, v in top_talkers],
            'streams': len(self.flow_list),
            'dns_top': dict(dns_q.most_common(20)),
            'tls_sni': dict(snis.most_common(20)),
            'credentials': [{'stream': c[0], 'protocol': c[1], 'endpoints': c[2], 'kind': c[3]}
                            for c in getattr(self, 'creds', [])[:50]],
            'alerts': [{'severity': s, 'message': m} for s, m in self.compute_alerts()],
            'iocs': {k: v[:50] for k, v in iocs.items()},
        }

    def write_alerts(self):
        self.section('ALERTS / ANOMALIES')
        alerts = self.compute_alerts()
        if not alerts:
            self.w('No anomalies detected by the built-in heuristics.')
        for sev, msg in alerts:
            self.w(f'[{sev:<6}] {msg}')

    def write_tshark(self):
        self.section('TSHARK STATISTICS (protocol hierarchy + expert info)')
        if not self.tshark:
            self.w('tshark not installed - install wireshark/tshark for these statistics and a richer packet decode.')
            return
        try:
            res = subprocess.run([self.tshark, '-n', '-r', self.path, '-q', '-z', 'io,phs', '-z', 'expert'],
                                 capture_output=True, text=True, timeout=600)
            self.w(res.stdout.rstrip() or res.stderr.rstrip())
        except Exception as e:
            self.w(f'tshark failed: {e}')

    def write_streams(self):
        self.section(f'REASSEMBLED STREAMS ({len(self.flow_list)}) - full payload as raw text, like "Follow Stream"')
        self.w('Legend: ">>>" = client -> server, "<<<" = server -> client. Binary chunks are shown as hex.')
        for f in self.flow_list:
            if not f.payload['c2s'] and not f.payload['s2c']:
                continue
            self.w()
            self.w(SUB)
            self.w(f"STREAM {f.idx}  {f.proto}/{f.app}  client {f.client[0]}:{f.client[1]}  <->  server {f.server[0]}:{f.server[1]}")
            self.w(f"  {fmt_ts(f.first_ts)} -> {fmt_ts(f.last_ts)}   payload c>s {f.payload['c2s']} B, s>c {f.payload['s2c']} B")
            for d in ('c2s', 's2c'):
                if f.truncated[d]:
                    self.w(f'  NOTE: {d} truncated at {self.max_stream_bytes} bytes (raise --max-stream-bytes, 0 = unlimited)')
            self.w(SUB)
            if f.idx in self.http_msgs:
                self._write_http_stream(f)
            elif f.app == 'TLS':
                self._write_tls_stream(f)
            else:
                self._write_raw_stream(f)

    def _merged_chunks(self, f):
        items = [(c[0], 0, d, c) for d in ('c2s', 's2c') for c in f.chunks(d)]
        items.sort(key=lambda x: (x[0], x[1]))
        merged = []
        for ts, _o, d, (cts, data, fr, gap) in items:
            if merged and merged[-1][0] == d and data is not None and merged[-1][1] is not None and f.proto == 'TCP':
                merged[-1][1] += data
                merged[-1][4] = fr
            else:
                merged.append([d, bytearray(data) if data is not None else None, cts, fr, fr, gap])
        return merged

    def _write_raw_stream(self, f):
        telnet = f.server[1] == 23 or f.client[1] == 23
        for d, data, ts, fr0, fr1, gap in self._merged_chunks(f):
            arrow = '>>>' if d == 'c2s' else '<<<'
            if data is None:
                self.w(f'{arrow} [{gap} bytes missing from capture]')
                continue
            data = bytes(data)
            if telnet:
                data = strip_telnet(data)
                if not data.strip(b'\x00'):
                    continue
            lo, hi = min(fr0, fr1), max(fr0, fr1)
            frames = f'frame {lo}' if lo == hi else f'frames {lo}-{hi}'
            self.w(f'{arrow} {fmt_ts(ts)}  {len(data)} bytes  ({frames})')
            if looks_textual(data):
                self.w(to_text(data).rstrip('\n'))
            else:
                self.w(hexdump(data, self.max_binary, '    '))

    def _write_tls_stream(self, f):
        for d in ('c2s', 's2c'):
            recs = tls_records(f.data(d))
            self.w(f"{'>>>' if d == 'c2s' else '<<<'} TLS records {d}: {len(recs)}")
            for ctype, ver, ln, hs, _frag in recs[:300]:
                self.w(f'    {TLS_CONTENT.get(ctype)}{"(" + hs + ")" if hs and ctype == 22 else ""}  {tls_ver_name(ver)}  len={ln}')
            if len(recs) > 300:
                self.w(f'    ... {len(recs) - 300} more records')
        self.w('    (application data is encrypted; provide keys to Wireshark via SSLKEYLOGFILE to decrypt)')

    def _write_http_stream(self, f):
        reqs, resps = self.http_msgs[f.idx]
        for i in range(max(len(reqs), len(resps))):
            for arrow, lst in (('>>>', reqs), ('<<<', resps)):
                if i >= len(lst):
                    continue
                m = lst[i]
                self.w(f'{arrow} {m["start"]}')
                for k, v in m['headers']:
                    self.w(f'{k}: {v}')
                self.w()
                if m['notes']:
                    self.w(f"[{'; '.join(m['notes'])}]")
                if m['body']:
                    if looks_textual(m['body']):
                        self.w(to_text(m['body']).rstrip('\n'))
                    else:
                        self.w(f"[binary body {len(m['body'])} bytes, {m['h'].get('content-type', '?')}]")
                        self.w(hexdump(m['body'], self.max_binary, '    '))
                self.w()
        c_used = sum(1 for _ in reqs)
        if not reqs or not resps:
            self.w(f'[{c_used} requests, {len(resps)} responses parsed]')

    def write_packets(self):
        self.section(f'PACKETS ({self.count}) - full decode of every layer and field' + (' + hex dump' if self.hex_in_packets else ''))
        use_tshark = self.engine == 'tshark' or (self.engine == 'auto' and self.tshark)
        if use_tshark and self.tshark:
            self.w('Decoder: tshark (Wireshark dissectors)')
            cmd = [self.tshark, '-n', '-r', self.path, '-V']
            if self.hex_in_packets:
                cmd.append('-x')
            if self.display_filter:
                cmd += ['-Y', self.display_filter]
            if self.max_packets:
                cmd += ['-c', str(self.max_packets)]
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors='replace')
                for line in proc.stdout:
                    self.out.write(line)
                proc.wait()
                if proc.returncode == 0:
                    return
                self.w(f'[tshark exited with {proc.returncode}: {proc.stderr.read().strip()} - falling back to scapy]')
            except Exception as e:
                self.w(f'[tshark failed: {e} - falling back to scapy]')
        self.w('Decoder: scapy')
        if self.display_filter:
            self.w('[note: --display-filter needs tshark; showing all packets]')
        prev = None
        with PcapReader(self.path) as reader:
            for n, pkt in enumerate(reader, 1):
                if self.max_packets and n > self.max_packets:
                    break
                ts = float(pkt.time)
                delta = ts - prev if prev is not None else 0.0
                prev = ts
                self.w()
                self.w(f'##### Frame {n}  {fmt_ts(ts)}  (+{ts - self.first_ts:.6f}s, delta {delta:.6f}s)  '
                       f'{getattr(pkt, "wirelen", None) or len(pkt)} bytes on wire, {len(pkt)} captured')
                self.w(f'Summary: {pkt.summary()}')
                try:
                    self.w(pkt.show(dump=True).rstrip())
                except Exception as e:
                    self.w(f'[decode error: {e}]')
                if self.hex_in_packets:
                    self.w('Hex:')
                    self.w(hexdump(bytes(pkt), 0, '  '))

    def run(self):
        self.progress(0.0, 'reading packets')
        self.collect()
        self.progress(40.0, 'reassembling streams')
        self.post_process()
        self.w(SEP)
        self.w(f'  PCAP ANALYSIS REPORT - {os.path.basename(self.original_path)}')
        self.w(f'  sections: {", ".join(self.sections)}')
        self.w(SEP)
        for i, s in enumerate(self.sections):
            self.progress(45.0 + 55.0 * i / len(self.sections), f'writing {s}')
            getattr(self, f'write_{s}')()
            self.out.flush()
        self.progress(100.0, 'done')
        self.w()
        self.w(SEP)
        self.w('  END OF REPORT')
        self.w(SEP)


def apply_bpf(path, bpf):
    """Pre-filter a capture with a BPF expression using tcpdump; returns temp file path."""
    tcpdump = shutil.which('tcpdump')
    if not tcpdump:
        raise SystemExit('--filter needs tcpdump installed')
    fd, tmp = tempfile.mkstemp(suffix='.pcap')
    os.close(fd)
    res = subprocess.run([tcpdump, '-r', path, '-w', tmp, bpf], capture_output=True, text=True)
    if res.returncode != 0:
        os.unlink(tmp)
        raise SystemExit(f'tcpdump filter failed: {res.stderr.strip()}')
    return tmp


def analyze_pcap(path, out, filter_bpf=None, display_name=None, **opts):
    """Write a full raw-text report of `path` into file-like `out`; returns the analyzer's summary() dict."""
    tmp = apply_bpf(path, filter_bpf) if filter_bpf else None
    try:
        a = PcapAnalyzer(tmp or path, out, original_path=display_name or path, **opts)
        a.run()
        return a.summary()
    finally:
        if tmp:
            os.unlink(tmp)


def parse_sections(only, skip):
    secs = [s.strip() for s in only.split(',')] if only else list(ALL_SECTIONS)
    if skip:
        drop = {s.strip() for s in skip.split(',')}
        secs = [s for s in secs if s not in drop]
    bad = [s for s in secs if s not in ALL_SECTIONS]
    if bad:
        raise SystemExit(f'unknown section(s): {", ".join(bad)}; valid: {", ".join(ALL_SECTIONS)}')
    return secs


def add_cli_args(p):
    p.add_argument('-o', '--output', help='write report to this file (default: stdout)')
    p.add_argument('--sections', help=f'comma list of sections to include (default all): {",".join(ALL_SECTIONS)}')
    p.add_argument('--skip', help='comma list of sections to leave out, e.g. "packets" for a short report')
    p.add_argument('--filter', dest='filter_bpf', help='BPF filter applied first, e.g. "host 10.0.0.5 and tcp port 80"')
    p.add_argument('--display-filter', help='Wireshark display filter for the PACKETS section (tshark only)')
    p.add_argument('--engine', choices=['auto', 'tshark', 'scapy'], default='auto', help='packet decoder (auto = tshark if installed)')
    p.add_argument('--no-hex', action='store_true', help='leave hex dumps out of the PACKETS section')
    p.add_argument('--max-packets', type=int, default=0, help='only analyze the first N packets (0 = all)')
    p.add_argument('--max-stream-bytes', type=int, default=10 * 1024 * 1024, help='payload bytes kept per stream direction (0 = unlimited)')
    p.add_argument('--max-binary', type=int, default=2048, help='bytes of hex shown per binary chunk in STREAMS (0 = unlimited)')
    p.add_argument('--extract', metavar='DIR', help='save HTTP bodies (files, pages, images) into DIR')


def run_cli(args, pcap):
    if not os.path.isfile(pcap):
        raise SystemExit(f'file not found: {pcap}')
    opts = dict(sections=parse_sections(args.sections, args.skip), engine=args.engine,
                max_stream_bytes=args.max_stream_bytes, max_binary=args.max_binary, hex_in_packets=not args.no_hex,
                display_filter=args.display_filter, max_packets=args.max_packets, extract_dir=args.extract)
    if args.output:
        with open(args.output, 'w', encoding='utf-8', errors='replace') as fh:
            analyze_pcap(pcap, fh, filter_bpf=args.filter_bpf, **opts)
        print(f'[+] Report written to {args.output} ({fmt_bytes(os.path.getsize(args.output))})', file=sys.stderr)
    else:
        try:
            analyze_pcap(pcap, sys.stdout, filter_bpf=args.filter_bpf, **opts)
        except BrokenPipeError:
            pass


def main():
    p = argparse.ArgumentParser(description='Dump everything in a pcap/pcapng file as raw text.')
    p.add_argument('pcap', help='pcap or pcapng file')
    add_cli_args(p)
    args = p.parse_args()
    run_cli(args, args.pcap)


if __name__ == '__main__':
    main()
