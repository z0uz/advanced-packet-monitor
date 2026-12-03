import io

import pytest

from conftest import DEMO
from netmon import pcap_analyzer


def run(**opts):
    out = io.StringIO()
    summary = pcap_analyzer.analyze_pcap(DEMO, out, engine='scapy', **opts)
    return out.getvalue(), summary


def test_full_report_has_every_section():
    text, summary = run()
    for title in ('FILE INFORMATION', 'CLEARTEXT CREDENTIALS', 'ALERTS / ANOMALIES', 'END OF REPORT'):
        assert title in text
    assert summary['packets'] == 104
    assert summary['streams'] > 10


def test_credentials_and_iocs_found():
    text, summary = run(sections=['credentials', 'iocs'])
    assert 'hunter2' in text                      # HTTP query-string password
    assert 'admin@corp.example' in text
    kinds = {c['protocol'] for c in summary['credentials']}
    assert {'HTTP', 'FTP'} <= kinds
    assert all('value' not in c for c in summary['credentials'])  # summary is redacted


def test_alerts_detect_scan_and_arp_spoofing():
    _, summary = run(sections=['alerts'])
    msgs = ' '.join(a['message'] for a in summary['alerts'])
    assert 'Port scan' in msgs
    assert 'ARP spoofing' in msgs
    assert 'tunneling' in msgs


def test_progress_callback_reaches_100():
    seen = []
    run(sections=['info'], progress=lambda pct, msg: seen.append(pct))
    assert seen[0] == 0 and seen[-1] == 100


def test_parse_sections_rejects_unknown():
    with pytest.raises(SystemExit):
        pcap_analyzer.parse_sections('nope', None)
