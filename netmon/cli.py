"""Command line entry point"""
import logging
import os
from logging.handlers import RotatingFileHandler
from threading import Thread

from netmon import pcap_analyzer
from netmon.capture import ARPScanner, AdvancedPacketMonitor
from netmon import config, store
from netmon.web import app, configure_auth


def setup_logging(level='INFO'):
    os.makedirs(config.DATA_DIR, exist_ok=True)
    handlers = [logging.StreamHandler()]
    try:
        handlers.append(RotatingFileHandler(os.path.join(config.DATA_DIR, 'netmon.log'), maxBytes=5_000_000, backupCount=3))
    except OSError:
        pass
    logging.basicConfig(level=getattr(logging, str(level).upper(), logging.INFO), handlers=handlers,
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    logging.getLogger('werkzeug').setLevel(logging.WARNING)


def start_monitor(interface=None, replay=None, write=None):
    """Start packet monitor and ARP scanner in background"""
    store.start()
    monitor = AdvancedPacketMonitor(interface=interface)
    if write:
        from scapy.utils import PcapWriter
        monitor.packet_writer = PcapWriter(write, append=True, sync=True)
        print(f"[+] Saving captured packets to {write}")
    if replay:
        Thread(target=monitor.replay_file, args=(replay,), daemon=True).start()
        return

    # Start ARP Scanner
    scanner = ARPScanner(interface)
    scanner.start()

    # Start Packet Monitor
    capture_thread = Thread(target=monitor.start, daemon=True)
    capture_thread.start()

def main():
    import argparse
    import sys

    # Offline mode: full raw-text analysis of a capture file, no dashboard, no root needed
    if '--pcap' in sys.argv or any(a.startswith('--pcap=') for a in sys.argv):
        p = argparse.ArgumentParser(description='Advanced Packet Monitor - offline PCAP analysis')
        p.add_argument('--pcap', required=True, metavar='FILE', help='pcap/pcapng file to analyze')
        pcap_analyzer.add_cli_args(p)
        args = p.parse_args()
        pcap_analyzer.run_cli(args, args.pcap)
        return

    parser = argparse.ArgumentParser(description='Advanced Packet Monitor')
    parser.add_argument('--interface', '-i', help='Network interface')
    parser.add_argument('--port', '-p', type=int, default=config.PORT, help=f'Web server port (default {config.PORT})')
    parser.add_argument('--host', default=config.HOST,
                        help=f'Web server bind address (default {config.HOST}; use 0.0.0.0 for remote access, which enables a password)')
    parser.add_argument('--password', help='Dashboard password (or NETMON_PASSWORD); auto-generated for non-local binds')
    parser.add_argument('--no-auth', action='store_true', help='Disable the dashboard password (not recommended)')
    parser.add_argument('--pcap', metavar='FILE',
                        help='Analyze a pcap/pcapng file and print EVERYTHING as raw text (see --pcap --help)')
    parser.add_argument('--replay', metavar='FILE', help='Load a pcap/pcapng into the live dashboard instead of sniffing')
    parser.add_argument('--update-intel', action='store_true',
                        help='Download free threat blocklists and GeoIP/ASN databases, then exit')
    parser.add_argument('--log-level', default='INFO', help='Logging level (DEBUG, INFO, WARNING)')
    parser.add_argument('--write', '-w', metavar='FILE', help='Also save every captured packet to this pcap file')

    args = parser.parse_args()
    setup_logging(args.log_level)
    if args.update_intel:
        from netmon import enrich
        enrich.update()
        return

    print("\n" + "="*80)
    print("Advanced Packet Monitor - Complete Network Analysis")
    print("="*80)

    start_monitor(interface=args.interface, replay=args.replay, write=args.write)

    password = configure_auth(args.host, args.password, args.no_auth)
    shown = 'localhost' if args.host in ('127.0.0.1', 'localhost', '::1') else args.host
    print(f"[+] Web dashboard: http://{shown}:{args.port}")
    if password:
        src = 'given' if (args.password or config.PASSWORD) else 'generated'
        print(f"[+] Dashboard login: user '{config.USERNAME}', password ({src}): {password}")
    elif args.host not in ('127.0.0.1', 'localhost', '::1'):
        print("[!] WARNING: dashboard is reachable from the network WITHOUT a password")
    print("[+] PCAP analysis: open the PCAP tab in the dashboard, or run with --pcap FILE")
    print("[+] Press Ctrl+C to stop")
    print("="*80 + "\n")

    app.run(host=args.host, port=args.port, debug=False, threaded=True)

if __name__ == "__main__":
    main()
