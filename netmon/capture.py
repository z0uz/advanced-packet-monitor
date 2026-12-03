"""Live capture, packet decoding and alerting"""
from datetime import datetime
from collections import defaultdict
import time
import logging
import traceback
from scapy.all import sniff, PcapReader, IPv6, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, Ether, ARP, ICMP, srp, RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11AssoReq, Dot11AssoResp, Dot11Elt
import socket
import threading

from netmon.config import ALERT_COOLDOWN, MAX_CONNECTIONS, MAX_DNS_PER_IP, SCAN_PORT_THRESHOLD, SCAN_WINDOW
from netmon.state import monitor_data

log = logging.getLogger('netmon.capture')


def record_error(packet, exc):
    tb = traceback.extract_tb(exc.__traceback__)
    where = f'{tb[-1].name}:{tb[-1].lineno}' if tb else '?'
    try:
        summary = packet.summary()
    except Exception:
        summary = '<unprintable packet>'
    entry = {'time': datetime.now().isoformat(timespec='seconds'), 'error': f'{type(exc).__name__}: {exc}',
             'where': where, 'packet': summary[:200]}
    with monitor_data['lock']:
        monitor_data['stats']['errors'] += 1
        n = monitor_data['stats']['errors']
        monitor_data['errors'].append(entry)
    # full traceback for the first few, then one line every 100 to keep the log readable
    if n <= 5:
        log.exception('packet processing failed (%s)', summary[:120], exc_info=exc)
    elif n % 100 == 0:
        log.warning('%d packet processing errors so far; latest: %s at %s', n, entry['error'], where)
from netmon.services import ActivityAnalyzer, ServiceMapper
from netmon.rdns import reverse_dns
from netmon import enrich, store
from netmon.secrets_audit import scan_packet_for_leaks
from netmon.streams import HTTP_START, StreamAssembler


class ARPScanner:
    def __init__(self, interface=None):
        self.interface = interface
        self.running = False
        
    def scan(self):
        """Perform active ARP scan to identify devices"""
        while self.running:
            try:
                # Get local IP and subnet
                my_ip = AdvancedPacketMonitor.get_my_ip_static()
                if my_ip == "127.0.0.1": 
                    time.sleep(10)
                    continue
                    
                # Assume /24 subnet for simplicity
                subnet = '.'.join(my_ip.split('.')[:3]) + '.0/24'
                
                # Create ARP request
                arp = ARP(pdst=subnet)
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = ether/arp
                
                # Send and receive
                result = srp(packet, timeout=2, verbose=0, iface=self.interface)[0]
                
                timestamp = datetime.now()
                for sent, received in result:
                    ip = received.psrc
                    mac = received.hwsrc
                    
                    with monitor_data['lock']:
                        if ip not in monitor_data['devices']:
                            monitor_data['devices'][ip] = {
                                'ip': ip,
                                'mac': mac,
                                'name': AdvancedPacketMonitor.get_device_name_static(ip, mac),
                                'first_seen': timestamp.isoformat(),
                                'last_seen': timestamp.isoformat(),
                                'packets_sent': 0,
                                'packets_received': 0,
                                'bytes_sent': 0,
                                'bytes_received': 0,
                                'status': 'online',
                                'discovery_method': 'arp_scan'
                            }
                        else:
                            # Update existing device
                            monitor_data['devices'][ip]['status'] = 'online'
                            monitor_data['devices'][ip]['last_seen'] = timestamp.isoformat()
                            if monitor_data['devices'][ip]['mac'] == 'unknown':
                                monitor_data['devices'][ip]['mac'] = mac
            except Exception as e:
                print(f"ARP Scan Error: {e}")
            
            # Wait before next scan
            time.sleep(60)

    def start(self):
        self.running = True
        thread = threading.Thread(target=self.scan, daemon=True)
        thread.start()

    def stop(self):
        self.running = False

class AdvancedPacketMonitor:
    def __init__(self, interface=None):
        self.syn_tracker = defaultdict(dict)
        self.alert_last = {}
        self.arp_table = {}
        self.packet_writer = None
        self.replay = False
        self.streams = StreamAssembler()
        self.interface = interface
        self.packet_count = 0
        self.my_ip = self.get_my_ip()
    
    @staticmethod
    def get_my_ip_static():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    def get_my_ip(self):
        return self.get_my_ip_static()
    
    def format_hex_dump(self, data, bytes_per_line=16):
        """Format data as hex dump"""
        lines = []
        for i in range(0, min(len(data), 512), bytes_per_line):
            chunk = data[i:i+bytes_per_line]
            hex_part = ' '.join(f'{b:02x}' for b in chunk)
            ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            lines.append({
                'offset': f'{i:04x}',
                'hex': hex_part,
                'ascii': ascii_part
            })
        return lines
    
    def extract_printable(self, data):
        """Extract printable text"""
        if isinstance(data, bytes):
            try:
                return data.decode('utf-8', errors='ignore')
            except:
                return ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
        return str(data)
    
    def _alert_once(self, key, now):
        last = self.alert_last.get(key)
        if last is not None and now - last < ALERT_COOLDOWN:
            return False
        self.alert_last[key] = now
        if len(self.alert_last) > 50000:
            self.alert_last.clear()
        return True

    def detect_suspicious_activity(self, packet_info):
        """Detect suspicious patterns (rate-limited so one event does not flood the alert list)"""
        alerts = []
        details = packet_info.get('details', {})
        src, dst = packet_info.get('src_ip'), packet_info.get('dst_ip')
        now = time.time()

        # Port scan: many distinct destination ports from one source to one target in a short window
        if details.get('flags') == 'S' and 'dport' in details:
            ports = self.syn_tracker[(src, dst)]
            ports[details['dport']] = now
            for p, t in list(ports.items()):
                if now - t > SCAN_WINDOW:
                    del ports[p]
            if len(ports) >= SCAN_PORT_THRESHOLD and self._alert_once(('scan', src, dst), now):
                alerts.append({
                    'type': 'Port Scan',
                    'severity': 'high',
                    'message': f"Port scan: {src} sent SYN to {len(ports)} ports on {dst} within {SCAN_WINDOW}s"
                })
            if len(self.syn_tracker) > 10000:
                self.syn_tracker.clear()

        # Threat intelligence: destination IPs and names that are on a downloaded blocklist
        bl = enrich.blocklist()
        if len(bl):
            names = [details.get('sni'), details.get('query'), (packet_info.get('http_info') or {}).get('host')]
            for ip in (dst, src):
                hit = ip and bl.match_ip(ip)
                if hit and self._alert_once(('ti', ip), now):
                    alerts.append({'type': 'Threat Intel', 'severity': 'high',
                                   'message': f"Traffic between {src} and {dst}: {ip} is on blocklist {hit} {enrich.geo_label(ip)}".rstrip()})
            for name in filter(None, names):
                hit = bl.match_domain(name)
                if hit and self._alert_once(('ti', name), now):
                    alerts.append({'type': 'Threat Intel', 'severity': 'high',
                                   'message': f"{src} contacted {name}, which is on blocklist {hit}"})

        # Cleartext / risky services
        dport = details.get('dport', 0)
        if dport in [23, 21, 445, 139, 135] and self._alert_once(('port', src, dst, dport), now):
            alerts.append({
                'type': 'Unusual Port',
                'severity': 'low',
                'message': f"Connection from {src} to {dst} on uncommon/cleartext port {dport}"
            })

        # ARP spoofing: the same IP announced by a different MAC
        if packet_info.get('protocol') == 'ARP' and details.get('operation') == 'Reply':
            mac = details.get('hwsrc')
            known = self.arp_table.get(src)
            if known and mac and known != mac and self._alert_once(('arp', src, known, mac), now):
                alerts.append({
                    'type': 'ARP Spoofing',
                    'severity': 'high',
                    'message': f"{src} moved from MAC {known} to {mac} (possible ARP spoofing / MITM)"
                })
            if mac:
                self.arp_table[src] = mac

        return alerts

    def get_device_name(self, ip, mac=None):
        """Try to identify device"""
        try:
            hostname = reverse_dns(ip)
            return hostname
        except:
            if mac:
                # Check MAC vendor
                oui = mac[:8].upper().replace(':', '')
                if 'APPLE' in oui or any(x in mac.upper() for x in ['00:03:93', '00:1B:63', '04:0C:CE']):
                    return f"Apple Device ({ip})"
                elif any(x in mac.upper() for x in ['00:15:5D', '00:50:F2']):
                    return f"Microsoft Device ({ip})"
            return f"Unknown ({ip})"

    @staticmethod
    def get_device_name_static(ip, mac=None):
        try:
            return reverse_dns(ip)
        except:
             if mac and mac != 'unknown':
                # Simple vendor check
                oui = mac[:8].upper().replace(':', '')
                vendors = {
                    '00:03:93': 'Apple', '00:1B:63': 'Apple', '04:0C:CE': 'Apple',
                    '00:15:5D': 'Microsoft', '00:50:F2': 'Microsoft',
                    'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi',
                    '00:1A:11': 'Google', 'F4:F5:D8': 'Google'
                }
                for v_oui, vendor in vendors.items():
                    if v_oui.replace(':','') in oui:
                        return f"{vendor} Device"
        return "Unknown Device"
    
    def analyze_http(self, payload):
        """Parse an HTTP request/response header block"""
        try:
            text = self.extract_printable(payload) if not isinstance(payload, (bytes, bytearray)) else \
                bytes(payload).split(b'\r\n\r\n', 1)[0].decode('latin-1')
            if not HTTP_START.match(text.encode('latin-1') + b'\r\n'):
                return None
            lines = text.split('\r\n')
            headers = {}
            for line in lines[1:]:
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            low = {k.lower(): v for k, v in headers.items()}
            first = lines[0].split(' ', 2)
            if not text.startswith('HTTP/'):
                return {
                    'type': 'request',
                    'method': first[0],
                    'path': first[1] if len(first) > 1 else '/',
                    'host': low.get('host', 'unknown'),
                    'user_agent': low.get('user-agent', 'unknown'),
                    'headers': headers
                }
            return {
                'type': 'response',
                'status': first[1] if len(first) > 1 else 'unknown',
                'reason': first[2] if len(first) > 2 else '',
                'content_type': low.get('content-type', 'unknown'),
                'server': low.get('server', ''),
                'headers': headers
            }
        except Exception:
            return None

    def process_packet(self, packet):
        """Process each packet with detailed analysis"""
        try:
            self.packet_count += 1
            timestamp = datetime.fromtimestamp(float(packet.time)) if self.replay else datetime.now()
            with monitor_data['lock']:
                monitor_data['raw_packets'].append(packet)
            if self.packet_writer is not None:
                self.packet_writer.write(packet)
            
            # Basic packet info
            packet_info = {
                'id': self.packet_count,
                'timestamp': timestamp.strftime('%H:%M:%S.%f')[:-3],
                'full_timestamp': timestamp.isoformat(),
                'size': len(packet),
                'protocol': 'OTHER',
                'details': {},
                'payload': None,
                'hex_dump': None,
                'http_info': None,
                'direction': 'unknown'
            }
            
            # Handle 802.11 Monitor Mode packets (RadioTap header)
            if packet.haslayer(RadioTap):
                packet_info['is_wifi_monitor'] = True
                
                # Get signal strength if available
                try:
                    packet_info['signal_dbm'] = packet[RadioTap].dBm_AntSignal
                except:
                    packet_info['signal_dbm'] = None
                
                if packet.haslayer(Dot11):
                    dot11 = packet[Dot11]
                    packet_info['src_mac'] = dot11.addr2 if dot11.addr2 else 'unknown'
                    packet_info['dst_mac'] = dot11.addr1 if dot11.addr1 else 'unknown'
                    packet_info['bssid'] = dot11.addr3 if dot11.addr3 else 'unknown'
                    
                    # Frame type detection
                    frame_type = dot11.type
                    frame_subtype = dot11.subtype
                    
                    if frame_type == 0:  # Management frames
                        packet_info['protocol'] = 'WIFI_MGMT'
                        if packet.haslayer(Dot11Beacon):
                            packet_info['protocol'] = 'WIFI_BEACON'
                            # Extract SSID
                            try:
                                elt = packet[Dot11Elt]
                                while elt:
                                    if elt.ID == 0:  # SSID
                                        ssid = elt.info.decode('utf-8', errors='ignore')
                                        packet_info['ssid'] = ssid if ssid else '<hidden>'
                                        break
                                    elt = elt.payload.getlayer(Dot11Elt)
                            except:
                                packet_info['ssid'] = '<unknown>'
                        elif packet.haslayer(Dot11ProbeReq):
                            packet_info['protocol'] = 'WIFI_PROBE_REQ'
                            try:
                                elt = packet[Dot11Elt]
                                if elt and elt.ID == 0:
                                    packet_info['probe_ssid'] = elt.info.decode('utf-8', errors='ignore')
                            except:
                                pass
                        elif packet.haslayer(Dot11ProbeResp):
                            packet_info['protocol'] = 'WIFI_PROBE_RESP'
                        elif packet.haslayer(Dot11AssoReq):
                            packet_info['protocol'] = 'WIFI_ASSOC_REQ'
                        elif packet.haslayer(Dot11AssoResp):
                            packet_info['protocol'] = 'WIFI_ASSOC_RESP'
                        elif frame_subtype == 11:
                            packet_info['protocol'] = 'WIFI_AUTH'
                        elif frame_subtype == 12:
                            packet_info['protocol'] = 'WIFI_DEAUTH'
                    elif frame_type == 1:  # Control frames
                        packet_info['protocol'] = 'WIFI_CTRL'
                    elif frame_type == 2:  # Data frames
                        packet_info['protocol'] = 'WIFI_DATA'
                    
                    # Track WiFi devices by MAC
                    with monitor_data['lock']:
                        src_mac = packet_info['src_mac']
                        if src_mac and src_mac != 'unknown' and src_mac != 'ff:ff:ff:ff:ff:ff':
                            mac_key = f"wifi_{src_mac}"
                            if mac_key not in monitor_data['devices']:
                                monitor_data['devices'][mac_key] = {
                                    'ip': 'WiFi Device',
                                    'mac': src_mac,
                                    'name': f"WiFi Device ({src_mac[-8:]})",
                                    'first_seen': timestamp.isoformat(),
                                    'last_seen': timestamp.isoformat(),
                                    'packets_sent': 0,
                                    'packets_received': 0,
                                    'bytes_sent': 0,
                                    'bytes_received': 0,
                                    'ssid': packet_info.get('ssid', ''),
                                    'signal': packet_info.get('signal_dbm'),
                                    'wifi_device': True
                                }
                            else:
                                monitor_data['devices'][mac_key]['last_seen'] = timestamp.isoformat()
                                monitor_data['devices'][mac_key]['packets_sent'] += 1
                                monitor_data['devices'][mac_key]['bytes_sent'] += packet_info['size']
                                if packet_info.get('signal_dbm'):
                                    monitor_data['devices'][mac_key]['signal'] = packet_info['signal_dbm']
                                if packet_info.get('ssid'):
                                    monitor_data['devices'][mac_key]['ssid'] = packet_info['ssid']
                        
                        # Log interesting WiFi events
                        if packet_info['protocol'] in ['WIFI_PROBE_REQ', 'WIFI_AUTH', 'WIFI_DEAUTH', 'WIFI_ASSOC_REQ']:
                            activity_msg = {
                                'WIFI_PROBE_REQ': f"📡 Device {src_mac[-8:]} searching for network: {packet_info.get('probe_ssid', 'any')}",
                                'WIFI_AUTH': f"🔐 Device {src_mac[-8:]} authenticating to network",
                                'WIFI_DEAUTH': f"⚠️ Device {src_mac[-8:]} disconnected/deauth",
                                'WIFI_ASSOC_REQ': f"🔗 Device {src_mac[-8:]} associating to network"
                            }.get(packet_info['protocol'], '')
                            
                            if activity_msg:
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': f"WiFi {src_mac[-8:]}",
                                    'ip': src_mac,
                                    'action': packet_info['protocol'],
                                    'service': 'WiFi',
                                    'category': 'Network',
                                    'icon': '📡',
                                    'source': 'WIFI_MONITOR',
                                    'description': activity_msg
                                })
            
            # Ethernet layer (normal mode)
            elif packet.haslayer(Ether):
                packet_info['src_mac'] = packet[Ether].src
                packet_info['dst_mac'] = packet[Ether].dst
            
            # IP layer (works for both monitor mode data frames and normal mode)
            if packet.haslayer(IP):
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                packet_info['ttl'] = packet[IP].ttl
                packet_info['ip_len'] = packet[IP].len
            elif packet.haslayer(IPv6):
                packet_info['src_ip'] = packet[IPv6].src
                packet_info['dst_ip'] = packet[IPv6].dst
                packet_info['ttl'] = packet[IPv6].hlim
                packet_info['ip_len'] = packet[IPv6].plen
                packet_info['ip_version'] = 6
            else:
                # No IP layer - use MAC addresses as identifiers (monitor mode)
                packet_info['src_ip'] = packet_info.get('src_mac', 'unknown')
                packet_info['dst_ip'] = packet_info.get('dst_mac', 'unknown')
            
            # Determine direction
            if packet_info.get('src_ip') == self.my_ip:
                packet_info['direction'] = 'outgoing'
            elif packet_info.get('dst_ip') == self.my_ip:
                packet_info['direction'] = 'incoming'
            elif packet_info.get('is_wifi_monitor'):
                packet_info['direction'] = 'captured'  # Monitor mode captures all
            else:
                packet_info['direction'] = 'forwarded'
            
            # Update device info (skip for WiFi monitor mode - handled separately above)
            if not packet_info.get('is_wifi_monitor') and packet_info.get('src_ip'):
                with monitor_data['lock']:
                    if packet_info['src_ip'] not in monitor_data['devices']:
                        monitor_data['devices'][packet_info['src_ip']] = {
                            'ip': packet_info['src_ip'],
                            'mac': packet_info.get('src_mac', 'unknown'),
                            'name': self.get_device_name(packet_info['src_ip'], packet_info.get('src_mac')),
                            'first_seen': timestamp.isoformat(),
                            'packets_sent': 0,
                            'packets_received': 0,
                            'bytes_sent': 0,
                            'bytes_received': 0
                        }
                    
                    # Update bandwidth stats
                    if packet_info['direction'] == 'outgoing':
                        monitor_data['devices'][packet_info['src_ip']]['packets_sent'] += 1
                        monitor_data['devices'][packet_info['src_ip']]['bytes_sent'] += packet_info['size']
                        monitor_data['bandwidth'][packet_info['src_ip']]['sent'] += packet_info['size']
                    elif packet_info['direction'] == 'incoming':
                        if packet_info['dst_ip'] in monitor_data['devices']:
                            monitor_data['devices'][packet_info['dst_ip']]['packets_received'] += 1
                            monitor_data['devices'][packet_info['dst_ip']]['bytes_received'] += packet_info['size']
                            monitor_data['bandwidth'][packet_info['dst_ip']]['received'] += packet_info['size']
            
            # TCP
            if packet.haslayer(TCP):
                packet_info['protocol'] = 'TCP'
                packet_info['details'] = {
                    'sport': packet[TCP].sport,
                    'dport': packet[TCP].dport,
                    'flags': str(packet[TCP].flags),
                    'seq': packet[TCP].seq,
                    'ack': packet[TCP].ack,
                    'window': packet[TCP].window
                }
                
                with monitor_data['lock']:
                    monitor_data['stats']['tcp'] += 1
                    monitor_data['ports'][packet[TCP].dport] += 1
                    
                    # Detect HTTPS
                    if packet[TCP].dport == 443 or packet[TCP].sport == 443:
                        monitor_data['stats']['https'] += 1
                        packet_info['protocol'] = 'HTTPS'
                    # Detect HTTP
                    elif packet[TCP].dport == 80 or packet[TCP].sport == 80:
                        monitor_data['stats']['http'] += 1
                        packet_info['protocol'] = 'HTTP'
                    
                    # Port-based Activity Detection for important protocols
                    dport = packet[TCP].dport
                    important_ports = [21, 22, 23, 25, 110, 143, 445, 465, 587, 993, 995, 3389, 5060, 5061, 5900]
                    if dport in important_ports:
                        activity = ActivityAnalyzer.analyze_port_activity(
                            dport, packet_info['src_ip'], packet_info['dst_ip'], packet_info['size']
                        )
                        if activity:
                            session_key = f"{packet_info['src_ip']}:{activity['service']}:{dport}"
                            last_seen = monitor_data['active_sessions'].get(session_key)
                            
                            should_log = True
                            if last_seen:
                                last_time = datetime.fromisoformat(last_seen)
                                if (timestamp - last_time).seconds < 60:
                                    should_log = False
                            
                            if should_log:
                                monitor_data['active_sessions'][session_key] = timestamp.isoformat()
                                device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': device_name,
                                    'ip': packet_info['src_ip'],
                                    'action': activity['action'],
                                    'service': activity['service'],
                                    'category': activity['category'],
                                    'icon': activity['icon'],
                                    'port': dport,
                                    'source': 'PORT',
                                    'description': activity['description']
                                })
                
                # Analyze payload
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    packet_info['payload_size'] = len(payload)
                    packet_info['payload'] = self.extract_printable(payload[:1000])
                    packet_info['hex_dump'] = self.format_hex_dump(payload)
                    
                    # Reassemble the TCP stream so headers / ClientHellos split over packets are still seen
                    tcp = packet[TCP]
                    http_heads, sni = self.streams.feed(
                        (packet_info['src_ip'], tcp.sport, packet_info['dst_ip'], tcp.dport),
                        tcp.seq, bytes(payload), str(tcp.flags))

                    # HTTP analysis - capture FULL details (any port)
                    for head in http_heads:
                        http_info = self.analyze_http(head)
                        if http_info:
                            packet_info['http_info'] = http_info
                            store.enqueue('http', (timestamp.isoformat(), packet_info['src_ip'], packet_info['dst_ip'],
                                                   http_info.get('type'), http_info.get('method'), http_info.get('host'),
                                                   http_info.get('path'), http_info.get('status'), http_info.get('user_agent')))
                            with monitor_data['lock']:
                                monitor_data['http_requests'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'src_ip': packet_info['src_ip'],
                                    'dst_ip': packet_info['dst_ip'],
                                    'info': http_info
                                })
                                
                                # Log HTTP activity with FULL URL details
                                if http_info.get('type') == 'request':
                                    host = http_info.get('host', packet_info['dst_ip'])
                                    path = http_info.get('path', '/')
                                    method = http_info.get('method', 'GET')
                                    user_agent = http_info.get('user_agent', 'Unknown')
                                    full_url = f"http://{host}{path}"
                                    
                                    # Identify service
                                    service = ServiceMapper.identify(host)
                                    device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                    
                                    # Determine action based on path/method
                                    action = 'browsing'
                                    if method == 'POST':
                                        action = 'submitting form on'
                                    elif '/search' in path or 'q=' in path:
                                        action = 'searching on'
                                    elif '/login' in path or '/auth' in path:
                                        action = 'logging into'
                                    elif '/api/' in path:
                                        action = 'using API on'
                                    elif any(ext in path.lower() for ext in ['.mp4', '.webm', '.m3u8', '.ts']):
                                        action = 'streaming video from'
                                    elif any(ext in path.lower() for ext in ['.mp3', '.wav', '.flac', '.m4a']):
                                        action = 'streaming audio from'
                                    elif any(ext in path.lower() for ext in ['.jpg', '.png', '.gif', '.webp']):
                                        action = 'loading images from'
                                    elif any(ext in path.lower() for ext in ['.pdf', '.doc', '.xls', '.zip']):
                                        action = 'downloading file from'
                                    
                                    monitor_data['activity_stream'].append({
                                        'timestamp': timestamp.isoformat(),
                                        'device': device_name,
                                        'ip': packet_info['src_ip'],
                                        'action': action,
                                        'service': service['name'] if service else host,
                                        'category': service['cat'] if service else 'Web',
                                        'icon': ActivityAnalyzer.get_icon(service['cat']) if service else '🌐',
                                        'domain': host,
                                        'full_url': full_url,
                                        'path': path,
                                        'method': method,
                                        'user_agent': user_agent,
                                        'protocol': 'HTTP',
                                        'dst_ip': packet_info['dst_ip'],
                                        'bytes': packet_info['size'],
                                        'source': 'HTTP'
                                    })
                    
                    # Detect content type
                    if sni or payload.startswith(b'\x17\x03\x03') or payload.startswith(b'\x16\x03'):
                        packet_info['content_type'] = 'TLS/SSL Encrypted'
                        if sni:
                            packet_info['details']['sni'] = sni
                            
                            # Service Identification
                            service = ServiceMapper.identify(sni)
                            service_name = service['name'] if service else None
                            
                            with monitor_data['lock']:
                                monitor_data['visited_sites'][sni]['count'] += 1
                                monitor_data['visited_sites'][sni]['last_seen'] = timestamp.isoformat()
                                monitor_data['visited_sites'][sni]['ips'].add(packet_info['src_ip'])
                                monitor_data['visited_sites'][sni]['type'] = 'HTTPS'
                                
                                # Activity Stream - Log EVERYTHING with full details
                                session_key = f"{packet_info['src_ip']}:{sni}"
                                last_seen = monitor_data['active_sessions'].get(session_key)
                                
                                should_log = True
                                if last_seen:
                                    last_time = datetime.fromisoformat(last_seen)
                                    if (timestamp - last_time).seconds < 10:  # 10s debounce for more detail
                                        should_log = False
                                
                                if should_log:
                                    monitor_data['active_sessions'][session_key] = timestamp.isoformat()
                                    device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                    
                                    # Get service info or create generic entry
                                    if service:
                                        activity = ActivityAnalyzer.generate_activity_description(service, packet_info)
                                        icon = activity['icon'] if activity else '🌐'
                                        action = activity['action'] if activity else 'accessing'
                                        service_name = service['name']
                                        category = service['cat']
                                    else:
                                        # Unknown service - still log it with full domain
                                        icon = '🌐'
                                        action = 'visiting'
                                        service_name = sni  # Show full domain as service
                                        category = 'Web'
                                    
                                    monitor_data['activity_stream'].append({
                                        'timestamp': timestamp.isoformat(),
                                        'device': device_name,
                                        'ip': packet_info['src_ip'],
                                        'action': action,
                                        'service': service_name,
                                        'category': category,
                                        'icon': icon,
                                        'domain': sni,
                                        'full_url': f"https://{sni}/",
                                        'protocol': 'HTTPS',
                                        'dst_ip': packet_info.get('dst_ip', ''),
                                        'bytes': packet_info['size'],
                                        'source': 'SNI'
                                    })
                                
                    elif payload.startswith(b'GET ') or payload.startswith(b'POST '):
                        packet_info['content_type'] = 'HTTP Request'
                    elif payload.startswith(b'HTTP/'):
                        packet_info['content_type'] = 'HTTP Response'
                    elif b'{' in payload[:10] or b'[' in payload[:10]:
                        packet_info['content_type'] = 'JSON'
                    elif sum(32 <= b < 127 for b in payload) / len(payload) > 0.7:
                        packet_info['content_type'] = 'Text'
                    else:
                        packet_info['content_type'] = 'Binary'
            
            # UDP
            elif packet.haslayer(UDP):
                packet_info['protocol'] = 'UDP'
                dport = packet[UDP].dport
                sport = packet[UDP].sport
                packet_info['details'] = {
                    'sport': sport,
                    'dport': dport,
                    'length': packet[UDP].len
                }
                
                # Detect specific UDP protocols
                if dport == 51820 or sport == 51820:
                    packet_info['protocol'] = 'WireGuard'
                    packet_info['content_type'] = 'WireGuard VPN (Encrypted)'
                    packet_info['details']['service'] = 'WireGuard VPN'
                    packet_info['details']['note'] = 'Traffic is encrypted - cannot decrypt without VPN keys'
                elif dport == 443 or sport == 443:
                    packet_info['protocol'] = 'QUIC'
                    packet_info['content_type'] = 'QUIC/HTTP3 (Encrypted)'
                    packet_info['details']['service'] = 'QUIC (HTTP/3)'
                elif dport == 1194 or sport == 1194:
                    packet_info['protocol'] = 'OpenVPN'
                    packet_info['content_type'] = 'OpenVPN (Encrypted)'
                    packet_info['details']['service'] = 'OpenVPN'
                elif dport in [500, 4500] or sport in [500, 4500]:
                    packet_info['protocol'] = 'IPSec'
                    packet_info['content_type'] = 'IPSec VPN'
                    packet_info['details']['service'] = 'IPSec VPN'
                elif dport in [5060, 5061] or sport in [5060, 5061]:
                    packet_info['protocol'] = 'SIP'
                    packet_info['content_type'] = 'VoIP Signaling'
                    packet_info['details']['service'] = 'SIP VoIP'
                elif dport in range(16384, 32768) or sport in range(16384, 32768):
                    packet_info['protocol'] = 'RTP'
                    packet_info['content_type'] = 'RTP Media Stream'
                    packet_info['details']['service'] = 'Voice/Video Call'
                elif dport == 123 or sport == 123:
                    packet_info['protocol'] = 'NTP'
                    packet_info['content_type'] = 'Time Sync'
                    packet_info['details']['service'] = 'NTP Time'
                elif dport == 1900 or sport == 1900:
                    packet_info['protocol'] = 'SSDP'
                    packet_info['content_type'] = 'UPnP Discovery'
                    packet_info['details']['service'] = 'SSDP/UPnP'
                elif dport == 5353 or sport == 5353:
                    packet_info['protocol'] = 'mDNS'
                    packet_info['content_type'] = 'Multicast DNS'
                    packet_info['details']['service'] = 'mDNS/Bonjour'
                
                with monitor_data['lock']:
                    monitor_data['stats']['udp'] += 1
                    monitor_data['ports'][dport] += 1
                
                # DNS
                if packet.haslayer(DNS):
                    packet_info['protocol'] = 'DNS'
                    dns = packet[DNS]
                    
                    with monitor_data['lock']:
                        monitor_data['stats']['dns'] += 1
                    
                    if dns.qr == 0 and packet.haslayer(DNSQR):  # Query
                        query = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        packet_info['details']['query'] = query
                        packet_info['details']['type'] = 'Query'
                        packet_info['content_type'] = 'DNS Query'
                        
                        with monitor_data['lock']:
                            monitor_data['dns_queries'][packet_info['src_ip']].append({
                                'domain': query,
                                'timestamp': timestamp.isoformat()
                            })
                            store.enqueue('dns', (timestamp.isoformat(), packet_info['src_ip'], query))
                            del monitor_data['dns_queries'][packet_info['src_ip']][:-MAX_DNS_PER_IP]
                            
                            # Track visited site via DNS
                            monitor_data['visited_sites'][query]['count'] += 1
                            monitor_data['visited_sites'][query]['last_seen'] = timestamp.isoformat()
                            monitor_data['visited_sites'][query]['ips'].add(packet_info['src_ip'])
                            if monitor_data['visited_sites'][query]['type'] == 'unknown':
                                monitor_data['visited_sites'][query]['type'] = 'DNS'
                            
                            # DNS-based Activity Detection - Log ALL DNS queries
                            session_key = f"{packet_info['src_ip']}:DNS:{query}"
                            last_seen = monitor_data['active_sessions'].get(session_key)
                            
                            should_log = True
                            if last_seen:
                                last_time = datetime.fromisoformat(last_seen)
                                if (timestamp - last_time).seconds < 5:  # 5s debounce for DNS
                                    should_log = False
                            
                            if should_log:
                                monitor_data['active_sessions'][session_key] = timestamp.isoformat()
                                device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                
                                # Try to identify service
                                service = ServiceMapper.identify(query)
                                if service:
                                    icon = ActivityAnalyzer.get_icon(service['cat'])
                                    action = service.get('action', 'looking up')
                                    service_name = service['name']
                                    category = service['cat']
                                else:
                                    icon = '🔍'
                                    action = 'looking up'
                                    service_name = query
                                    category = 'DNS'
                                
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': device_name,
                                    'ip': packet_info['src_ip'],
                                    'action': action,
                                    'service': service_name,
                                    'category': category,
                                    'icon': icon,
                                    'domain': query,
                                    'full_url': f"dns://{query}",
                                    'protocol': 'DNS',
                                    'source': 'DNS'
                                })
                    else:  # Response
                        packet_info['details']['type'] = 'Response'
                        packet_info['content_type'] = 'DNS Response'
                        
                        # Extract answers
                        if dns.ancount > 0:
                            answers = []
                            for i in range(min(dns.ancount, 5)):
                                try:
                                    answer = packet[DNSRR][i] if dns.ancount > 1 else packet[DNSRR]
                                    if hasattr(answer, 'rdata'):
                                        answers.append(str(answer.rdata))
                                except:
                                    pass
                            packet_info['details']['answers'] = answers
                
                # Other UDP payload
                elif packet.haslayer(Raw):
                    payload = packet[Raw].load
                    packet_info['payload_size'] = len(payload)
                    packet_info['payload'] = self.extract_printable(payload[:1000])
                    packet_info['hex_dump'] = self.format_hex_dump(payload)
            
            # ICMP
            elif packet.haslayer(ICMP):
                packet_info['protocol'] = 'ICMP'
                packet_info['details'] = {
                    'type': packet[ICMP].type,
                    'code': packet[ICMP].code
                }
                
                with monitor_data['lock']:
                    monitor_data['stats']['icmp'] += 1
                
                # ICMP type names
                icmp_types = {
                    0: 'Echo Reply',
                    3: 'Destination Unreachable',
                    8: 'Echo Request',
                    11: 'Time Exceeded'
                }
                packet_info['details']['type_name'] = icmp_types.get(packet[ICMP].type, 'Unknown')
            
            # ARP
            elif packet.haslayer(ARP):
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
                packet_info['details'] = {
                    'operation': 'Request' if packet[ARP].op == 1 else 'Reply',
                    'hwsrc': packet[ARP].hwsrc,
                    'hwdst': packet[ARP].hwdst
                }
            
            # Update global stats
            with monitor_data['lock']:
                monitor_data['packets'].append(packet_info)
                monitor_data['stats']['total_packets'] += 1
                monitor_data['stats']['total_bytes'] += packet_info['size']
                monitor_data['protocols'][packet_info['protocol']] += 1
                
                # Connection tracking
                if 'src_ip' in packet_info and 'dst_ip' in packet_info:
                    conn_key = f"{packet_info['src_ip']}:{packet_info['dst_ip']}"
                    if conn_key not in monitor_data['connections'] and len(monitor_data['connections']) >= MAX_CONNECTIONS:
                        oldest = min(monitor_data['connections'], key=lambda k: monitor_data['connections'][k]['last_seen'] or '')
                        del monitor_data['connections'][oldest]
                    conn = monitor_data['connections'][conn_key]
                    conn['packets'] += 1
                    conn['bytes'] += packet_info['size']
                    if conn['first_seen'] is None:
                        conn['first_seen'] = timestamp.isoformat()
                    conn['last_seen'] = timestamp.isoformat()
                    conn['protocols'].add(packet_info['protocol'])
                    if 'dport' in packet_info.get('details', {}):
                        conn['ports'].add(packet_info['details']['dport'])
                    if 'flags' in packet_info.get('details', {}):
                        conn['flags'].append(packet_info['details']['flags'])
                        del conn['flags'][:-100]
                
                # Security alerts
                alerts = self.detect_suspicious_activity(packet_info)

                # Defensive cleartext secret / credential leak audit (strictly redacted)
                raw_payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else None
                now = time.time()
                for leak in scan_packet_for_leaks(packet_info, raw_payload):
                    dedupe = ('secret', leak['kind'], leak['src_ip'], leak['dst_ip'], leak['location'])
                    if self._alert_once(dedupe, now):
                        leak['timestamp'] = timestamp.isoformat()
                        leak['packet_id'] = packet_info['id']
                        monitor_data['secret_leaks'].append(leak)
                        monitor_data['stats']['secret_leaks'] += 1
                        target = leak['host'] or f"{leak['dst_ip']}:{leak['dst_port']}"
                        alerts.append({
                            'type': 'Cleartext Secret Exposure',
                            'severity': leak['severity'],
                            'message': (
                                f"{leak['kind']} from {leak['src_ip']} to {target} "
                                f"({leak['location']}: {leak['redacted_detail']})"
                            ),
                        })

                for alert in alerts:
                    alert['timestamp'] = timestamp.isoformat()
                    monitor_data['alerts'].append(alert)
                    store.enqueue('alert', alert)
        
        except Exception as e:
            # Keep capturing, but record the failure so decoding bugs are visible
            record_error(packet, e)
    
    def start(self):
        """Start monitoring"""
        print(f"[+] Starting advanced packet capture on {self.interface or 'default interface'}...")
        print(f"[+] Local IP: {self.my_ip}")
        try:
            sniff(
                iface=self.interface,
                prn=self.process_packet,
                store=False
            )
        except Exception as e:
            print(f"[!] Error: {e}")

    def replay_file(self, path):
        """Feed a pcap/pcapng file through the live analysis pipeline (dashboard replay mode)"""
        self.replay = True
        print(f"[+] Replaying {path} into the dashboard...")
        try:
            with PcapReader(path) as reader:
                for pkt in reader:
                    self.process_packet(pkt)
            print(f"[+] Replay finished: {self.packet_count} packets")
        except Exception as e:
            print(f"[!] Replay error: {e}")
