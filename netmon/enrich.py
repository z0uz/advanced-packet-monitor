"""Enrichment: MAC vendors, GeoIP/ASN for public IPs, and threat-intel blocklist matching.

Update the free feeds/databases with:  python3 -m netmon.enrich --update
"""
import gzip
import importlib.util
import ipaddress
import os
import shutil
import subprocess
import threading
import urllib.request
from datetime import date

from netmon import config

FEEDS = {
    # name: (url, kind)  - all free, no account needed
    'feodo_ips.txt': ('https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 'ip'),          # botnet C2 servers
    'et_compromised_ips.txt': ('https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'ip'),
    'spamhaus_drop.txt': ('https://www.spamhaus.org/drop/drop.txt', 'ip'),                         # hijacked netblocks
    'certpl_domains.txt': ('https://hole.cert.pl/domains/v2/domains.txt', 'domain'),              # phishing/malware
}
DBIP = {
    'dbip-country-lite.mmdb': 'https://download.db-ip.com/free/dbip-country-lite-{ym}.mmdb.gz',
    'dbip-asn-lite.mmdb': 'https://download.db-ip.com/free/dbip-asn-lite-{ym}.mmdb.gz',
}
FALLBACK_OUI = {
    '00:03:93': 'Apple', '00:1B:63': 'Apple', '04:0C:CE': 'Apple', 'F0:18:98': 'Apple', '3C:22:FB': 'Apple',
    '00:15:5D': 'Microsoft (Hyper-V)', '00:50:F2': 'Microsoft', 'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi',
    'E4:5F:01': 'Raspberry Pi', '00:1A:11': 'Google', 'F4:F5:D8': 'Google', '00:0C:29': 'VMware', '00:50:56': 'VMware',
    '08:00:27': 'VirtualBox', '52:54:00': 'QEMU/KVM', '00:1C:B3': 'Apple', '18:B4:30': 'Nest', 'FC:A6:67': 'Amazon',
}

_lock = threading.Lock()
_oui = None
_geo = {}
_bl = None


# ---------------------------------------------------------------- MAC vendor
def _load_oui():
    table = {}
    try:  # scapy reads Wireshark's manuf file when it exists (Wireshark < 4.2)
        from scapy.all import conf
        if conf.manufdb is not None and len(conf.manufdb):
            return conf.manufdb
    except Exception:
        pass
    cache = os.path.join(config.DATA_DIR, 'manuf.txt')
    if not os.path.exists(cache) and shutil.which('tshark'):  # Wireshark >= 4.2 has it compiled in
        try:
            out = subprocess.run(['tshark', '-G', 'manuf'], capture_output=True, text=True, timeout=30).stdout
            if out:
                os.makedirs(config.DATA_DIR, exist_ok=True)
                with open(cache, 'w') as f:
                    f.write(out)
        except (OSError, subprocess.SubprocessError):
            pass
    if os.path.exists(cache):
        with open(cache, errors='replace') as f:
            for line in f:
                parts = line.rstrip('\n').split('\t')
                if len(parts) >= 2 and len(parts[0].strip()) == 8:
                    table[parts[0].strip().upper()] = (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]).strip()
    return table or FALLBACK_OUI


def vendor(mac):
    """Manufacturer for a MAC address ('' if unknown). Randomized (privacy) MACs are labelled as such."""
    global _oui
    if not mac or mac in ('unknown', 'ff:ff:ff:ff:ff:ff'):
        return ''
    mac = mac.upper()
    try:
        if int(mac[:2], 16) & 0x02:
            return 'Randomized MAC (private address)'
    except ValueError:
        return ''
    with _lock:
        if _oui is None:
            _oui = _load_oui()
    if hasattr(_oui, '_get_manuf'):
        v = _oui._get_manuf(mac.lower())
        return '' if not v or v.lower() == mac.lower() else v
    return _oui.get(mac[:8], FALLBACK_OUI.get(mac[:8], ''))


# ---------------------------------------------------------------- GeoIP / ASN
def _reader(path):
    if not path or not os.path.exists(path):
        return None
    if path not in _geo:
        try:
            import maxminddb
            _geo[path] = maxminddb.open_database(path)
        except Exception:
            _geo[path] = None
    return _geo[path]


def _db(name, override):
    return override or os.path.join(config.DATA_DIR, name)


def geoip(ip):
    """{'country': 'US', 'country_name': 'United States', 'city': ..., 'asn': 15169, 'org': 'Google LLC'} or {}"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if not addr.is_global:
        return {}
    out = {}
    with _lock:
        geo = _reader(_db('dbip-country-lite.mmdb', config.GEOIP_DB))
        asn = _reader(_db('dbip-asn-lite.mmdb', config.ASN_DB))
    try:
        if geo:
            r = geo.get(ip) or {}
            c = r.get('country') or {}
            out['country'] = c.get('iso_code', '')
            out['country_name'] = (c.get('names') or {}).get('en', '')
            if r.get('city'):
                out['city'] = (r['city'].get('names') or {}).get('en', '')
        if asn:
            r = asn.get(ip) or {}
            out['asn'] = r.get('autonomous_system_number')
            out['org'] = r.get('autonomous_system_organization', '')
    except Exception:
        pass
    return {k: v for k, v in out.items() if v}


def geo_label(ip):
    g = geoip(ip)
    if not g:
        return ''
    bits = [g.get('country', '')]
    if g.get('asn'):
        bits.append(f"AS{g['asn']} {g.get('org', '')}".strip())
    return ' / '.join(b for b in bits if b)


# ---------------------------------------------------------------- blocklists
class Blocklist:
    def __init__(self, directory):
        self.ips, self.nets, self.domains, self.sources = set(), [], set(), {}
        if not os.path.isdir(directory):
            return
        for fn in sorted(os.listdir(directory)):
            if not fn.endswith('.txt'):
                continue
            with open(os.path.join(directory, fn), errors='replace') as f:
                for line in f:
                    item = line.split(';')[0].split('#')[0].strip().lower()
                    if item.startswith(('0.0.0.0 ', '127.0.0.1 ')):  # hosts-file format
                        item = item.split()[1]
                    if not item or ' ' in item:
                        continue
                    try:
                        if '/' in item:
                            self.nets.append(ipaddress.ip_network(item, strict=False))
                        else:
                            self.ips.add(str(ipaddress.ip_address(item)))
                    except ValueError:
                        self.domains.add(item.rstrip('.'))
                    self.sources.setdefault(item, fn)

    def __len__(self):
        return len(self.ips) + len(self.nets) + len(self.domains)

    def match_ip(self, ip):
        if ip in self.ips:
            return self.sources.get(ip, 'blocklist')
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not a.is_global:
            return None
        for n in self.nets:
            if a in n:
                return self.sources.get(str(n), 'blocklist')
        return None

    def match_domain(self, name):
        name = (name or '').lower().rstrip('.')
        parts = name.split('.')
        for i in range(len(parts) - 1):
            d = '.'.join(parts[i:])
            if d in self.domains:
                return self.sources.get(d, 'blocklist')
        return None


def blocklist():
    global _bl
    with _lock:
        if _bl is None:
            _bl = Blocklist(config.BLOCKLIST_DIR)
    return _bl


def reload_blocklist():
    global _bl
    with _lock:
        _bl = None
    return blocklist()


def _fetch(url, dest, gz=False):
    req = urllib.request.Request(url, headers={'User-Agent': 'advanced-packet-monitor'})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    if gz:
        data = gzip.decompress(data)
    tmp = dest + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(data)
    os.replace(tmp, dest)
    return len(data)


def update(verbose=True):
    """Download the free threat feeds and DB-IP lite GeoIP/ASN databases into DATA_DIR."""
    os.makedirs(config.BLOCKLIST_DIR, exist_ok=True)
    results = {}
    for name, (url, _kind) in FEEDS.items():
        try:
            results[name] = f'{_fetch(url, os.path.join(config.BLOCKLIST_DIR, name))} bytes'
        except Exception as e:
            results[name] = f'failed: {e}'
    today = date.today()
    months = [f'{today.year}-{today.month:02d}',
              f'{today.year - (today.month == 1)}-{(today.month - 2) % 12 + 1:02d}']
    for name, url in DBIP.items():
        for ym in months:  # this month's file may not be published yet
            try:
                results[name] = f'{_fetch(url.format(ym=ym), os.path.join(config.DATA_DIR, name), gz=True)} bytes ({ym})'
                break
            except Exception as e:
                results[name] = f'failed: {e}'
    _geo.clear()
    bl = reload_blocklist()
    if verbose:
        for k, v in results.items():
            print(f'  {k:<26} {v}')
        print(f'[+] Blocklist entries loaded: {len(bl)}  (data dir: {config.DATA_DIR})')
        if importlib.util.find_spec('maxminddb') is None:
            print('[!] pip install maxminddb  to enable country/ASN lookups')
    return results


def _cli():
    import argparse
    p = argparse.ArgumentParser(description='Update/check enrichment data')
    p.add_argument('--update', action='store_true', help='download threat feeds and GeoIP/ASN databases')
    p.add_argument('lookup', nargs='*', help='IPs, domains or MACs to look up')
    a = p.parse_args()
    if a.update:
        update()
    for item in a.lookup:
        if ':' in item and len(item) == 17:
            print(item, '->', vendor(item) or 'unknown vendor')
        else:
            bl = blocklist()
            hit = bl.match_ip(item) or bl.match_domain(item)
            print(item, '->', geo_label(item) or '-', '| BLOCKLISTED (' + hit + ')' if hit else '')


if __name__ == '__main__':
    _cli()
