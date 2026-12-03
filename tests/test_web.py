import base64

import pytest

from conftest import DEMO
from netmon import web
from netmon.capture import AdvancedPacketMonitor


@pytest.fixture()
def client():
    web.AUTH['password'] = None
    return web.app.test_client()


def auth(pw):
    return {'Authorization': 'Basic ' + base64.b64encode(f'admin:{pw}'.encode()).decode()}


def test_no_password_only_answers_localhost(client):
    assert client.get('/', base_url='http://127.0.0.1:9000').status_code == 200
    assert client.get('/', base_url='http://attacker.example').status_code == 403


def test_password_generated_for_remote_bind(client):
    pw = web.configure_auth('0.0.0.0')
    try:
        assert pw
        assert client.get('/api/full-stats').status_code == 401
        assert client.get('/api/full-stats', headers=auth('wrong')).status_code == 401
        assert client.get('/api/full-stats', headers=auth(pw)).status_code == 200
    finally:
        web.AUTH['password'] = None


def test_cross_origin_post_blocked(client):
    r = client.post('/api/pcap/analyze', base_url='http://localhost', headers={'Origin': 'http://evil.example'})
    assert r.status_code == 403


def test_pcap_job_lifecycle(client):
    with open(DEMO, 'rb') as f:
        r = client.post('/api/pcap/analyze', base_url='http://localhost',
                        data={'file': (f, 'demo.pcap'), 'skip': 'packets,tshark'})
    assert r.status_code == 202
    jid = r.get_json()['id']
    job = web.jobs().wait(jid, timeout=120)
    assert job['status'] == 'done', job['error']
    prev = client.get(f'/api/pcap/preview/{jid}', base_url='http://localhost').get_json()
    assert 'PCAP ANALYSIS REPORT' in prev['report'] and prev['summary']['packets'] == 104
    dl = client.get(f'/api/pcap/report/{jid}', base_url='http://localhost')
    assert dl.status_code == 200 and b'END OF REPORT' in dl.data
    assert client.delete(f'/api/pcap/report/{jid}', base_url='http://localhost').status_code == 200
    assert client.get(f'/api/pcap/report/{jid}', base_url='http://localhost').status_code == 404


def test_replay_feeds_dashboard_and_delta(client):
    AdvancedPacketMonitor().replay_file(DEMO)
    full = client.get('/api/full-stats', base_url='http://localhost').get_json()
    assert full['stats']['total_packets'] >= 104
    assert full['stats']['errors'] == 0
    hosts = {h['info'].get('host') for h in full['http_requests']}
    assert 'example.com' in hosts
    last = full['packets'][-1]['id']
    delta = client.get(f'/api/full-stats?since={last}', base_url='http://localhost').get_json()
    assert delta['packets'] == []


def test_bad_report_id(client):
    assert client.get('/api/pcap/report/../../etc/passwd', base_url='http://localhost').status_code == 404
