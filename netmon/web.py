"""Flask dashboard and JSON API"""
import os
import uuid
from datetime import datetime
from flask import Flask, render_template, jsonify, request, send_file
from scapy.all import wrpcap

import hmac
import io
import secrets
from flask import Response

from netmon import config, pcap_analyzer
from netmon.jobs import JobManager
from netmon import enrich, store
from netmon.secrets_audit import compute_hygiene_posture
from netmon.state import monitor_data
from netmon.ai import ai_analyzer

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = config.PCAP_MAX_UPLOAD_MB * 1024 * 1024

AUTH = {'user': config.USERNAME, 'password': config.PASSWORD}
LOOPBACK_HOSTS = {'localhost', '127.0.0.1', '::1', '[::1]'}
_jobs = None


def jobs():
    global _jobs
    if _jobs is None:
        _jobs = JobManager()
    return _jobs


def configure_auth(host, password=None, no_auth=False):
    """Decide whether the dashboard needs a password. Returns the password in use (or None)."""
    pw = password or config.PASSWORD
    if not pw and not no_auth and not config.NO_AUTH and host not in LOOPBACK_HOSTS:
        pw = secrets.token_urlsafe(12)
    AUTH['password'] = None if (no_auth or config.NO_AUTH) and not password else (pw or None)
    return AUTH['password']


@app.before_request
def _check_access():
    if AUTH['password']:
        a = request.authorization
        if not (a and hmac.compare_digest((a.username or '').encode(), AUTH['user'].encode())
                and hmac.compare_digest((a.password or '').encode(), AUTH['password'].encode())):
            return Response('Authentication required\n', 401, {'WWW-Authenticate': 'Basic realm="netmon"'})
    elif request.host.rsplit(':', 1)[0] not in LOOPBACK_HOSTS:
        # No password: only answer to localhost names (blocks DNS-rebinding from web pages)
        return Response('Dashboard has no password; set NETMON_PASSWORD to allow remote access\n', 403)
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        origin = request.headers.get('Origin')
        if origin and origin.split('://', 1)[-1] != request.host:
            return jsonify({'error': 'cross-origin request blocked'}), 403


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'DENY')
    resp.headers.setdefault('Referrer-Policy', 'no-referrer')
    resp.headers.setdefault('Cache-Control', 'no-store')
    return resp


@app.route('/')
def index():
    """Serve the dashboard"""
    return render_template('advanced_dashboard.html')

@app.route('/api/ai-analysis')
def get_ai_analysis():
    """API endpoint for AI analysis"""
    # Snapshot under the lock, then call the (slow) model without holding it
    snapshot = None
    with monitor_data['lock']:
        if ai_analyzer.should_analyze():
            ai_analyzer.last_analysis_time = datetime.now()
            snapshot = {
                'stats': dict(monitor_data['stats']),
                'devices': dict(monitor_data['devices']),
                'alerts': list(monitor_data['alerts']),
            }
    if snapshot is not None:
        analysis = ai_analyzer.analyze_traffic(snapshot)
        with monitor_data['lock']:
            monitor_data['ai_analysis'] = {
                **analysis,
                'last_update': datetime.now().isoformat()
            }
    with monitor_data['lock']:
        return jsonify(monitor_data['ai_analysis'])

@app.route('/api/packet/<int:packet_id>')
def get_packet_details(packet_id):
    """API endpoint for individual packet details"""
    with monitor_data['lock']:
        for pkt in monitor_data['packets']:
            if pkt['id'] == packet_id:
                return jsonify(pkt)
        return jsonify({'error': 'Packet not found'}), 404

@app.route('/packet/<int:packet_id>')
def packet_detail_page(packet_id):
    """Serve packet detail page"""
    return render_template('packet_detail.html', packet_id=packet_id)

@app.route('/api/full-stats')
def get_full_stats():
    """API endpoint for complete statistics"""
    with monitor_data['lock']:
        # Calculate uptime
        uptime = datetime.now() - monitor_data['stats']['start_time']
        
        # Top talkers by bandwidth
        top_talkers = []
        for ip, device in monitor_data['devices'].items():
            total_bytes = device['bytes_sent'] + device['bytes_received']
            top_talkers.append({
                'ip': ip,
                'name': device['name'],
                'bytes_sent': device['bytes_sent'],
                'bytes_received': device['bytes_received'],
                'total_bytes': total_bytes,
                'packets_sent': device['packets_sent'],
                'packets_received': device['packets_received']
            })
        top_talkers.sort(key=lambda x: x['total_bytes'], reverse=True)
        
        # Top connections
        top_connections = []
        for conn_key, conn in sorted(
            monitor_data['connections'].items(),
            key=lambda x: x[1]['bytes'],
            reverse=True
        )[:20]:
            parts = conn_key.split(':')
            src = parts[0] if len(parts) > 0 else 'unknown'
            dst = parts[1] if len(parts) > 1 else 'unknown'
            top_connections.append({
                'src': src,
                'dst': dst,
                'packets': conn['packets'],
                'bytes': conn['bytes'],
                'protocols': list(conn['protocols']),
                'ports': list(conn['ports'])[:10],
                'duration': conn['last_seen']
            })
        
        # Top ports
        top_ports = [
            {'port': port, 'count': count}
            for port, count in sorted(
                monitor_data['ports'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:20]
        ]
        
        # Protocol distribution
        protocols = [
            {'name': proto, 'count': count}
            for proto, count in monitor_data['protocols'].items()
        ]
        
        # Visited sites list
        visited_list = []
        for site, data in sorted(monitor_data['visited_sites'].items(), key=lambda x: x[1]['last_seen'], reverse=True)[:50]:
            visited_list.append({
                'domain': site,
                'count': data['count'],
                'last_seen': data['last_seen'],
                'device_count': len(data['ips']),
                'type': data['type']
            })
        
        since = request.args.get('since', type=int)
        packets = [p for p in monitor_data['packets'] if since is None or p.get('id', 0) > since]
        devices = [{**d, 'vendor': enrich.vendor(d.get('mac'))} for d in monitor_data['devices'].values()]
        for tt in top_talkers[:10]:
            tt['geo'] = enrich.geo_label(tt['ip'])
        return jsonify({
            'timestamp': datetime.now().isoformat(),
            'since': since,
            'packets': packets,
            'devices': devices,
            'errors': list(monitor_data['errors'])[-20:],
            'top_talkers': top_talkers[:10],
            'top_connections': top_connections,
            'top_ports': top_ports,
            'protocols': protocols,
            'dns_queries': {
                ip: queries[-20:] for ip, queries in monitor_data['dns_queries'].items()
            },
            'http_requests': list(monitor_data['http_requests'])[-20:],
            'alerts': list(monitor_data['alerts']),
            'secret_leaks': list(monitor_data['secret_leaks']),
            'hygiene': compute_hygiene_posture(monitor_data['stats'], monitor_data['protocols'], monitor_data['secret_leaks']),
            'stats': {
                **monitor_data['stats'],
                'uptime_seconds': uptime.total_seconds(),
                'packets_per_second': monitor_data['stats']['total_packets'] / max(uptime.total_seconds(), 1),
                'bytes_per_second': monitor_data['stats']['total_bytes'] / max(uptime.total_seconds(), 1)
            },
            'visited_sites': visited_list,
            'activity_stream': list(monitor_data['activity_stream'])
        })

@app.route('/api/history')
def history():
    """Search the persisted history: /api/history?type=alerts|dns|http|devices|sites&q=text&limit=200"""
    kind = request.args.get('type', 'alerts')
    if store.store is None:
        return jsonify({'error': 'history is disabled (NETMON_PERSIST=0)'}), 400
    if kind not in store.HISTORY:
        return jsonify({'error': f'type must be one of {sorted(store.HISTORY)}'}), 400
    store.store.flush()
    return jsonify(store.store.search(kind, request.args.get('q', ''), request.args.get('limit', 200),
                                      request.args.get('offset', 0)))


@app.route('/api/enrich')
def enrich_lookup():
    """Look up GeoIP/ASN, blocklist status or MAC vendor: /api/enrich?q=8.8.8.8"""
    q = (request.args.get('q') or '').strip()
    bl = enrich.blocklist()
    return jsonify({'query': q, 'geo': enrich.geoip(q), 'vendor': enrich.vendor(q) if len(q) == 17 else '',
                    'blocklisted': bl.match_ip(q) or bl.match_domain(q), 'blocklist_entries': len(bl)})


def _pcap_opts(form):
    secs = pcap_analyzer.parse_sections(form.get('sections') or None, form.get('skip') or None)
    return {
        'sections': secs,
        'hex_in_packets': form.get('no_hex') not in ('1', 'true', 'on'),
        'display_filter': form.get('display_filter') or None,
        'max_packets': int(form.get('max_packets') or 0),
    }


def _job_response(job, sync, preview_bytes):
    if sync:
        job = jobs().wait(job['id'])
        if job['status'] == 'error':
            return jsonify({'error': job['error']}), 400
        return pcap_preview(job['id'], preview_bytes)
    return jsonify(jobs().public(job)), 202


@app.route('/api/pcap/analyze', methods=['POST'])
def pcap_analyze():
    """Upload a pcap/pcapng file; analysis runs in the background (poll /api/pcap/jobs/<id>).
    Pass sync=1 to wait and get the report preview in the response (handy for curl)."""
    f = request.files.get('file')
    if f is None or not f.filename:
        return jsonify({'error': 'no file uploaded (form field "file")'}), 400
    name = os.path.basename(f.filename)
    try:
        opts = _pcap_opts(request.form)
    except (SystemExit, ValueError) as e:
        return jsonify({'error': str(e)}), 400
    src = os.path.join(jobs().dir, uuid.uuid4().hex + '.upload')
    f.save(src)
    job = jobs().submit(src, name, opts, bpf=request.form.get('filter') or None)
    return _job_response(job, request.values.get('sync') in ('1', 'true'),
                         int(request.form.get('preview_bytes') or 5 * 1024 * 1024))


@app.route('/api/pcap/jobs')
def pcap_jobs():
    return jsonify(jobs().list())


@app.route('/api/pcap/jobs/<rid>')
def pcap_job(rid):
    job = jobs().get(rid)
    if not job:
        return jsonify({'error': 'job not found'}), 404
    return jsonify(jobs().public(job, with_summary=request.args.get('summary') == '1'))


@app.route('/api/pcap/preview/<rid>')
def pcap_preview(rid, limit=None):
    """First part of a finished report as JSON (the dashboard shows this)"""
    job = jobs().get(rid)
    if not job or job['status'] != 'done' or not os.path.exists(job['path']):
        return jsonify({'error': 'report not found'}), 404
    limit = limit or int(request.args.get('bytes') or 5 * 1024 * 1024)
    size = os.path.getsize(job['path'])
    with open(job['path'], encoding='utf-8', errors='replace') as fh:
        text = fh.read(limit)
    return jsonify({'id': rid, 'name': job['name'], 'size': size, 'truncated': size > len(text.encode('utf-8')),
                    'report': text, 'summary': job.get('summary')})


@app.route('/api/pcap/report/<rid>', methods=['GET', 'DELETE'])
def pcap_report(rid):
    """Download (GET) or delete (DELETE) a generated report"""
    job = jobs().get(rid)
    if request.method == 'DELETE':
        return (jsonify({'deleted': rid}) if job and jobs().delete(rid) else (jsonify({'error': 'report not found'}), 404))
    if not job or job['status'] != 'done' or not os.path.exists(job['path']):
        return jsonify({'error': 'report not found'}), 404
    base = os.path.splitext(job['name'])[0] or 'capture'
    return send_file(job['path'], mimetype='text/plain', as_attachment=request.args.get('inline') != '1',
                     download_name=f'{base}_report.txt')


@app.route('/api/pcap/ai/<rid>', methods=['POST'])
def pcap_ai(rid):
    """Ask the AI model for a threat assessment of a finished report (credentials are redacted)"""
    job = jobs().get(rid)
    if not job or job['status'] != 'done' or not job.get('summary'):
        return jsonify({'error': 'report not found'}), 404
    if job.get('ai') and request.args.get('refresh') != '1':
        return jsonify(job['ai'])
    job['ai'] = ai_analyzer.analyze_pcap_summary(job['summary'])
    return jsonify(job['ai'])


def _live_snapshot_pcap():
    with monitor_data['lock']:
        pkts = list(monitor_data['raw_packets'])
    if not pkts:
        return None
    path = os.path.join(jobs().dir, uuid.uuid4().hex + '.pcap')
    wrpcap(path, pkts)
    return path


@app.route('/api/export.pcap')
def export_pcap():
    """Download the packets captured so far (last MONITOR_KEEP_PACKETS) as a pcap"""
    path = _live_snapshot_pcap()
    if not path:
        return jsonify({'error': 'no packets captured yet'}), 400
    data = open(path, 'rb').read()
    os.unlink(path)
    return send_file(io.BytesIO(data), mimetype='application/vnd.tcpdump.pcap', as_attachment=True,
                     download_name=f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap")


@app.route('/api/export/report', methods=['GET', 'POST'])
def export_report():
    """Analyze the live capture buffer. POST starts a background job; GET waits and downloads the .txt"""
    path = _live_snapshot_pcap()
    if not path:
        return jsonify({'error': 'no packets captured yet'}), 400
    job = jobs().submit(path, 'live_capture.pcap', {})
    if request.method == 'POST':
        return jsonify(jobs().public(job)), 202
    job = jobs().wait(job['id'])
    if job['status'] == 'error':
        return jsonify({'error': job['error']}), 400
    return pcap_report(job['id'])


@app.route('/api/audit/report')
def audit_report():
    """Export a redacted cleartext hygiene & secret-leak compliance report (JSON or Markdown)."""
    with monitor_data['lock']:
        leaks = list(monitor_data['secret_leaks'])
        hygiene = compute_hygiene_posture(monitor_data['stats'], monitor_data['protocols'], leaks)
        total_packets = monitor_data['stats']['total_packets']
        device_count = len(monitor_data['devices'])
    generated_at = datetime.now().isoformat(timespec='seconds')
    if request.args.get('format') == 'json':
        return jsonify({
            'generated_at': generated_at,
            'total_packets': total_packets,
            'devices_observed': device_count,
            'hygiene': hygiene,
            'findings': leaks,
        })
    lines = [
        '# NetMon Network Hygiene & Cleartext Exposure Report',
        '',
        f'- **Generated:** {generated_at}',
        f'- **Hygiene Grade:** {hygiene["grade"]} ({hygiene["status"].replace("_", " ").upper()})',
        f'- **Encryption Ratio:** {hygiene["encryption_pct"]}% ({hygiene["encrypted_packets"]} encrypted vs {hygiene["cleartext_http_packets"]} cleartext HTTP packets)',
        f'- **Total Packets Analyzed:** {total_packets}',
        f'- **Devices Observed:** {device_count}',
        f'- **Cleartext Exposure Findings:** {len(leaks)} (all values strictly redacted)',
        '',
        '## Findings',
        '',
    ]
    if not leaks:
        lines.append('All clear — no cleartext passwords, API keys, tokens, or private keys were detected.')
    else:
        for i, l in enumerate(leaks, 1):
            target = l.get('host') or f"{l.get('dst_ip')}:{l.get('dst_port')}"
            lines.extend([
                f"### {i}. [{l.get('severity', '').upper()}] {l.get('kind')}",
                f"- **Time:** {l.get('timestamp', '')}",
                f"- **Flow:** `{l.get('src_ip')}` -> `{target}` ({l.get('protocol')})",
                f"- **Location:** `{l.get('location')}` — `{l.get('redacted_detail')}`",
                f"- **Remediation:** {l.get('remediation')}",
                '',
            ])
    body = '\n'.join(lines) + '\n'
    return Response(
        body,
        mimetype='text/markdown; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="netmon_hygiene_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.md"'},
    )
