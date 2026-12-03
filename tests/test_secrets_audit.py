import json

from scapy.all import Ether, IP, Raw, TCP

from netmon import web
from netmon.capture import AdvancedPacketMonitor
from netmon.secrets_audit import compute_hygiene_posture, scan_packet_for_leaks
from netmon.state import monitor_data


def _base_pkt(**overrides):
    pkt = {
        'id': 1,
        'protocol': 'HTTP',
        'src_ip': '192.168.1.50',
        'dst_ip': '93.184.216.34',
        'details': {'sport': 51234, 'dport': 80},
        'content_type': 'HTTP Request',
        'http_info': None,
        'payload': None,
    }
    pkt.update(overrides)
    return pkt


def test_http_basic_and_bearer_detected_and_redacted():
    secret_b64 = 'YWxpY2U6U3VwZXJTZWNyZXRQYXNzMTIz'
    pkt = _base_pkt(http_info={
        'type': 'request',
        'method': 'GET',
        'host': 'api.example.com',
        'path': '/v1/data?api_key=MY_SUPER_SECRET_KEY_999',
        'headers': {
            'Host': 'api.example.com',
            'Authorization': f'Basic {secret_b64}',
            'Cookie': 'session=SENSITIVE_COOKIE_VALUE_XYZ',
        },
    })
    findings = scan_packet_for_leaks(pkt)
    kinds = {f['kind'] for f in findings}
    assert 'HTTP Basic Auth (Cleartext)' in kinds
    assert 'Session Cookie Over HTTP' in kinds
    assert 'Sensitive Parameter in Cleartext URL' in kinds

    serialized = json.dumps(findings)
    assert secret_b64 not in serialized
    assert 'MY_SUPER_SECRET_KEY_999' not in serialized
    assert 'SENSITIVE_COOKIE_VALUE_XYZ' not in serialized


def test_payload_patterns_and_body_fields_redacted():
    gh_tok = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
    aws_key = 'AKIAIOSFODNN7EXAMPLE'
    raw = (
        b'POST /login HTTP/1.1\r\nHost: insecure.local\r\n\r\n'
        + f'{{"password": "MyRealPassword!42", "gh": "{gh_tok}", "aws": "{aws_key}"}}'.encode()
    )
    pkt = _base_pkt(payload=raw.decode())
    findings = scan_packet_for_leaks(pkt, raw)
    kinds = {f['kind'] for f in findings}
    assert 'GitHub Token Pattern' in kinds
    assert 'AWS Access Key Pattern' in kinds
    assert 'Cleartext Secret/Password Field' in kinds

    serialized = json.dumps(findings)
    assert 'MyRealPassword!42' not in serialized
    assert gh_tok not in serialized
    assert aws_key not in serialized


def test_ftp_cleartext_pass_detected_and_redacted():
    raw = b'PASS Hunter2Secret!\r\n'
    pkt = _base_pkt(protocol='TCP', details={'sport': 55000, 'dport': 21}, content_type='Text')
    findings = scan_packet_for_leaks(pkt, raw)
    assert any(f['kind'] == 'FTP Cleartext Password' for f in findings)
    assert 'Hunter2Secret!' not in json.dumps(findings)


def test_encrypted_traffic_is_skipped():
    pkt = _base_pkt(protocol='HTTPS', details={'sport': 55000, 'dport': 443}, content_type='TLS/SSL Encrypted')
    raw = b'\x17\x03\x03\x00\x20password=should_not_trigger'
    assert scan_packet_for_leaks(pkt, raw) == []


def test_live_pipeline_records_redacted_leak():
    with monitor_data['lock']:
        before = len(monitor_data['secret_leaks'])
    mon = AdvancedPacketMonitor()
    secret_val = 'TOP_SECRET_BEARER_TOKEN_12345'
    http_req = (
        b'GET /private HTTP/1.1\r\n'
        b'Host: plain.example.com\r\n'
        + f'Authorization: Bearer {secret_val}\r\n\r\n'.encode()
    )
    pkt = Ether() / IP(src='10.0.0.5', dst='10.0.0.10') / TCP(sport=44444, dport=80, flags='PA', seq=1) / Raw(load=http_req)
    mon.process_packet(pkt)

    with monitor_data['lock']:
        leaks = list(monitor_data['secret_leaks'])[before:]
        alerts = list(monitor_data['alerts'])
    assert leaks, 'Expected a cleartext secret exposure finding'
    assert secret_val not in json.dumps(leaks)
    assert secret_val not in json.dumps(alerts)


def test_expanded_patterns_and_protocols_redacted():
    db_url = 'postgres://admin:UltraSecretDBPass99@db.internal:5432/prod'
    gl_tok = 'glpat-abcdefghijklmnopqrstuvwx'
    raw = f'POST /cfg HTTP/1.1\r\nHost: internal\r\n\r\ndb={db_url}&gl={gl_tok}'.encode()
    findings = scan_packet_for_leaks(_base_pkt(payload=raw.decode()), raw)
    kinds = {f['kind'] for f in findings}
    assert 'Database Connection String with Credentials' in kinds
    assert 'GitLab Personal Access Token' in kinds
    blob = json.dumps(findings)
    assert 'UltraSecretDBPass99' not in blob
    assert gl_tok not in blob

    # SNMP v2c cleartext community string
    snmp_pkt = _base_pkt(protocol='UDP', details={'sport': 51000, 'dport': 161}, content_type='Binary')
    snmp_raw = b'\x30\x26\x02\x01\x01\x04\x06public\xa0\x19'
    snmp_findings = scan_packet_for_leaks(snmp_pkt, snmp_raw)
    assert any(f['kind'] == 'SNMP v1/v2c Cleartext Community String' for f in snmp_findings)
    assert 'public' not in json.dumps(snmp_findings)


def test_hygiene_posture_and_audit_report_endpoint():
    clean = compute_hygiene_posture({'http': 0, 'secret_leaks': 0}, {'HTTPS': 50}, [])
    assert clean['grade'] == 'A+' and clean['encryption_pct'] == 100.0

    leaky = compute_hygiene_posture({'http': 10, 'secret_leaks': 1}, {'HTTPS': 10}, [{'severity': 'high'}])
    assert leaky['grade'] == 'D' and leaky['status'] == 'action_required'

    web.AUTH['password'] = None
    client = web.app.test_client()
    r_md = client.get('/api/audit/report', base_url='http://localhost')
    assert r_md.status_code == 200 and b'NetMon Network Hygiene' in r_md.data
    r_json = client.get('/api/audit/report?format=json', base_url='http://localhost')
    assert r_json.status_code == 200 and 'hygiene' in r_json.get_json()
