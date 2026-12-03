"""Defensive cleartext secret & credential leak detector (redacted by design).

Scans unencrypted network traffic for patterns indicating exposed passwords,
API keys, tokens, private keys, database credentials, or cleartext protocol
authentication so operators can verify their network is "all clear" and
remediate leaks.

IMPORTANT: Raw secret values are NEVER stored, logged, or returned. Only
metadata (type, source/destination, field/location, and remediation guidance)
is emitted.
"""
import re
from urllib.parse import parse_qsl, urlsplit

# High-confidence secret token signatures (checked only on unencrypted payloads)
SECRET_PATTERNS = [
    (
        'Private Key Material',
        'high',
        re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----'),
        'Never transmit private keys over unencrypted channels; revoke and regenerate the key immediately.',
    ),
    (
        'Database Connection String with Credentials',
        'high',
        re.compile(r'\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/"\']+:[^@\s/"\']+@[^\s"\'<>]+', re.I),
        'Move database connections to TLS/SSL, remove credentials from cleartext traffic, and rotate the DB password.',
    ),
    (
        'AWS Access Key Pattern',
        'high',
        re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
        'Rotate the AWS access key in IAM and enforce HTTPS/TLS for all API requests.',
    ),
    (
        'GitHub Token Pattern',
        'high',
        re.compile(r'\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36})\b'),
        'Revoke the GitHub token in Developer Settings and transmit tokens only over HTTPS.',
    ),
    (
        'GitLab Personal Access Token',
        'high',
        re.compile(r'\bglpat-[A-Za-z0-9_-]{20,}\b'),
        'Revoke the GitLab token in User Settings and enforce HTTPS for Git/API access.',
    ),
    (
        'API Secret Key Pattern (sk-...)',
        'high',
        re.compile(r'\bsk-(?:live|test|proj|ant-api\d+)?[-_A-Za-z0-9]{20,}\b'),
        'Rotate the exposed API key with the provider and enforce TLS on all outbound requests.',
    ),
    (
        'Slack Token Pattern',
        'high',
        re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,}\b'),
        'Revoke and regenerate the Slack token and ensure requests use HTTPS.',
    ),
    (
        'Slack / Discord Webhook URL',
        'medium',
        re.compile(r'(?:hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+|discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)', re.I),
        'Rotate the webhook URL and transmit webhook calls strictly over HTTPS.',
    ),
    (
        'Google API Key Pattern',
        'high',
        re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'),
        'Restrict or rotate the Google API key in Cloud Console and switch to HTTPS.',
    ),
    (
        'SendGrid API Key Pattern',
        'high',
        re.compile(r'\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b'),
        'Revoke the SendGrid API key and ensure mail API traffic uses HTTPS.',
    ),
    (
        'npm / PyPI Registry Token',
        'high',
        re.compile(r'\b(?:npm_[A-Za-z0-9]{36}|pypi-AgEI[A-Za-z0-9_-]{30,})\b'),
        'Revoke the package registry token and configure registry endpoints to use HTTPS.',
    ),
    (
        'JWT Token in Cleartext',
        'high',
        re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),
        'Transmit bearer JWTs strictly over HTTPS/TLS and invalidate compromised sessions.',
    ),
]

# Sensitive query/form/JSON field names
SENSITIVE_FIELD_RE = re.compile(
    r'^(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|'
    r'auth[_-]?token|private[_-]?key|client[_-]?secret|session[_-]?id|token|pin|otp)$',
    re.I,
)

# Form-encoded or JSON key-value pairs in unencrypted body payloads
BODY_KV_RE = re.compile(
    r'(?:["\']?(?P<jkey>pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?token|'
    r'refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)["\']?\s*[:=]\s*'
    r'["\']?(?P<val>[^&\s"\',;}{]{3,}))',
    re.I,
)

# Cleartext auth headers in HTTP
SENSITIVE_HEADERS = {
    'authorization',
    'proxy-authorization',
    'x-api-key',
    'api-key',
    'x-auth-token',
    'x-access-token',
    'x-csrf-token',
}

# Cleartext legacy protocol auth commands (port -> (regex, label, remediation))
CLEARTEXT_PROTO_AUTH = {
    21: (
        re.compile(r'(?im)^PASS\s+\S+'),
        'FTP Cleartext Password',
        'Replace FTP with SFTP or FTPS and change the exposed password.',
    ),
    23: (
        re.compile(r'(?im)(?:password\s*:|login\s*:)'),
        'Telnet Cleartext Login Session',
        'Disable Telnet immediately and migrate remote administration to SSH.',
    ),
    110: (
        re.compile(r'(?im)^PASS\s+\S+'),
        'POP3 Cleartext Password',
        'Switch mail client to POP3S (port 995) or STARTTLS and change the password.',
    ),
    143: (
        re.compile(r'(?im)^\S+\s+LOGIN\s+\S+\s+\S+'),
        'IMAP Cleartext Login',
        'Switch mail client to IMAPS (port 993) or STARTTLS and change the password.',
    ),
    25: (
        re.compile(r'(?im)^AUTH\s+(?:PLAIN|LOGIN)(?:\s+\S+)?'),
        'SMTP Cleartext Auth',
        'Enforce STARTTLS or SMTPS (port 465/587 with TLS) and rotate mail credentials.',
    ),
    587: (
        re.compile(r'(?im)^AUTH\s+(?:PLAIN|LOGIN)(?:\s+\S+)?'),
        'SMTP Cleartext Auth',
        'Enforce STARTTLS before AUTH on port 587 and rotate mail credentials.',
    ),
    389: (
        re.compile(r'(?i)(?:cn=|uid=|dc=)'),
        'LDAP Cleartext Bind / Query',
        'Enable LDAPS (port 636) or StartTLS for directory authentication.',
    ),
    6379: (
        re.compile(r'(?im)^(?:\*\d+\r?\n\$\d+\r?\n)?AUTH\s+\S+'),
        'Redis Cleartext Auth',
        'Enable TLS on Redis or restrict access to loopback/private encrypted tunnels.',
    ),
}

ENCRYPTED_PROTOCOLS = {'HTTPS', 'WireGuard', 'QUIC', 'OpenVPN', 'IPSec'}
CLEARTEXT_PORTS = {21, 23, 25, 80, 110, 143, 161, 162, 389, 587, 6379, 8080}


def compute_hygiene_posture(stats, protocols, secret_leaks):
    """Calculate an encryption hygiene score and letter grade from live traffic stats."""
    encrypted = sum(protocols.get(p, 0) for p in ENCRYPTED_PROTOCOLS)
    cleartext_http = stats.get('http', 0)
    app_total = encrypted + cleartext_http
    encryption_pct = round((encrypted / app_total) * 100, 1) if app_total > 0 else 100.0

    leaks = list(secret_leaks)
    high_leaks = sum(1 for l in leaks if l.get('severity') == 'high')
    med_leaks = sum(1 for l in leaks if l.get('severity') == 'medium')

    if high_leaks > 0:
        grade = 'F' if high_leaks >= 3 else 'D'
        status = 'action_required'
    elif med_leaks > 0:
        grade = 'C'
        status = 'warning'
    elif encryption_pct < 75.0 and app_total >= 10:
        grade = 'B'
        status = 'warning'
    elif encryption_pct < 95.0 and app_total >= 10:
        grade = 'A'
        status = 'clear'
    else:
        grade = 'A+'
        status = 'clear'

    return {
        'grade': grade,
        'status': status,
        'encryption_pct': encryption_pct,
        'encrypted_packets': encrypted,
        'cleartext_http_packets': cleartext_http,
        'high_leaks': high_leaks,
        'medium_leaks': med_leaks,
        'total_leaks': stats.get('secret_leaks', len(leaks)),
        'monitored_checks': [
            'HTTP Basic / Bearer / Digest / API-Key Headers',
            'HTTP Session Cookies & URL Query Secrets',
            'Form & JSON Password / Secret Fields',
            'AWS, GitHub, GitLab, Stripe/OpenAI, Slack, Google, SendGrid, npm/PyPI Keys',
            'Database Connection Strings & PEM Private Keys & JWTs',
            'Legacy Cleartext Auth (FTP, Telnet, POP3, IMAP, SMTP, LDAP, Redis, SNMP v1/v2c)',
        ],
    }


def _make_finding(packet_info, kind, severity, location, redacted_detail, remediation, host=''):
    details = packet_info.get('details') or {}
    return {
        'kind': kind,
        'severity': severity,
        'protocol': packet_info.get('protocol', 'TCP'),
        'src_ip': packet_info.get('src_ip', 'unknown'),
        'dst_ip': packet_info.get('dst_ip', 'unknown'),
        'dst_port': details.get('dport', ''),
        'host': host or details.get('sni') or (packet_info.get('http_info') or {}).get('host', ''),
        'location': location,
        'redacted_detail': redacted_detail,
        'remediation': remediation,
    }


def _looks_encrypted(packet_info, raw_payload):
    if packet_info.get('protocol') in ENCRYPTED_PROTOCOLS:
        return True
    ct = (packet_info.get('content_type') or '').lower()
    if 'encrypted' in ct or 'tls' in ct or 'ssl' in ct:
        return True
    if raw_payload and (raw_payload.startswith(b'\x16\x03') or raw_payload.startswith(b'\x17\x03')):
        return True
    return False


def scan_packet_for_leaks(packet_info, raw_payload=None):
    """Return a list of redacted cleartext secret/credential exposure findings.

    Never includes any raw secret, token, cookie, or password value.
    """
    if _looks_encrypted(packet_info, raw_payload):
        return []

    findings = []
    seen_keys = set()

    def add(finding):
        dedupe_key = (finding['kind'], finding['location'], finding['dst_ip'], finding['dst_port'])
        if dedupe_key not in seen_keys:
            seen_keys.add(dedupe_key)
            findings.append(finding)

    details = packet_info.get('details') or {}
    dport = details.get('dport')

    # SNMP v1/v2c cleartext community string on UDP 161/162
    if packet_info.get('protocol') == 'UDP' and dport in (161, 162) and raw_payload:
        # ASN.1 SEQUENCE (0x30) + version INTEGER 0 (v1) or 1 (v2c)
        if raw_payload.startswith(b'\x30') and (b'\x02\x01\x00\x04' in raw_payload[:12] or b'\x02\x01\x01\x04' in raw_payload[:12]):
            add(_make_finding(
                packet_info,
                'SNMP v1/v2c Cleartext Community String',
                'medium',
                f'UDP Port {dport}',
                'SNMP community string transmitted in cleartext ([REDACTED])',
                'Upgrade network devices to SNMPv3 with authentication and privacy (authPriv).',
            ))

    http_info = packet_info.get('http_info')
    if http_info:
        host = http_info.get('host', '')
        headers = http_info.get('headers') or {}
        for hname, hval in headers.items():
            hlow = hname.lower()
            if hlow in SENSITIVE_HEADERS and hval:
                scheme = hval.split(' ', 1)[0] if hlow in ('authorization', 'proxy-authorization') and ' ' in hval else ''
                if scheme.lower() == 'basic':
                    add(_make_finding(
                        packet_info,
                        'HTTP Basic Auth (Cleartext)',
                        'high',
                        f'Header: {hname}',
                        f'{hname}: Basic [REDACTED]',
                        'Switch this service to HTTPS/TLS immediately and rotate the exposed password.',
                        host=host,
                    ))
                elif scheme.lower() in ('bearer', 'token', 'digest'):
                    add(_make_finding(
                        packet_info,
                        f'HTTP {scheme.title()} Auth (Cleartext)',
                        'high',
                        f'Header: {hname}',
                        f'{hname}: {scheme} [REDACTED]',
                        'Transmit auth tokens only over HTTPS/TLS and revoke the exposed token.',
                        host=host,
                    ))
                else:
                    add(_make_finding(
                        packet_info,
                        'Cleartext Auth/API Key Header',
                        'high',
                        f'Header: {hname}',
                        f'{hname}: [REDACTED]',
                        'Move this API call to HTTPS/TLS and rotate the exposed credential.',
                        host=host,
                    ))
            elif hlow in ('cookie', 'set-cookie') and hval:
                add(_make_finding(
                    packet_info,
                    'Session Cookie Over HTTP',
                    'medium',
                    f'Header: {hname}',
                    f'{hname}: [REDACTED]',
                    'Serve cookies only over HTTPS with the Secure and HttpOnly attributes enabled.',
                    host=host,
                ))

        # Check URL query parameters for sensitive names
        path = http_info.get('path') or ''
        if '?' in path:
            try:
                query = urlsplit(path).query
                for param, val in parse_qsl(query, keep_blank_values=False):
                    if SENSITIVE_FIELD_RE.match(param) and val:
                        add(_make_finding(
                            packet_info,
                            'Sensitive Parameter in Cleartext URL',
                            'high',
                            f'Query param: {param}',
                            f'?{param}=[REDACTED]',
                            'Never pass secrets in URLs; use HTTPS and send credentials in encrypted request bodies/headers.',
                            host=host,
                        ))
            except Exception:
                pass

    # Prepare textual payload if available (and textual enough to avoid binary noise)
    text = None
    if raw_payload:
        sample = raw_payload[:2048]
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
        if sample and (printable / len(sample)) >= 0.65:
            text = raw_payload[:4096].decode('utf-8', errors='ignore')
    elif packet_info.get('payload'):
        text = packet_info['payload']

    if not text:
        return findings

    # Check cleartext legacy protocol auth commands
    if dport in CLEARTEXT_PROTO_AUTH:
        rx, label, remediation = CLEARTEXT_PROTO_AUTH[dport]
        if rx.search(text):
            add(_make_finding(
                packet_info,
                label,
                'high',
                f'TCP Port {dport}',
                f'{label} detected ([REDACTED])',
                remediation,
            ))

    # Check high-confidence secret token signatures
    for kind, severity, rx, remediation in SECRET_PATTERNS:
        m = rx.search(text)
        if m:
            add(_make_finding(
                packet_info,
                kind,
                severity,
                'Cleartext Payload',
                f'Matched {kind} ([REDACTED, {len(m.group(0))} chars])',
                remediation,
            ))

    # Check form/JSON password or secret fields in body (skip HTTP header block to avoid duplicates)
    body_text = text.split('\r\n\r\n', 1)[1] if '\r\n\r\n' in text else text
    for m in BODY_KV_RE.finditer(body_text):
        key = m.group('jkey')
        add(_make_finding(
            packet_info,
            'Cleartext Secret/Password Field',
            'high',
            f'Payload field: {key}',
            f'{key}=[REDACTED]',
            'Encrypt traffic with HTTPS/TLS and rotate any credentials transmitted in cleartext.',
        ))

    return findings
