import os

from netmon import config, enrich


def test_randomized_mac_and_fallback_vendor():
    assert 'Randomized' in enrich.vendor('da:11:22:33:44:55')
    assert enrich.vendor('unknown') == ''
    assert enrich.vendor('b8:27:eb:01:02:03')  # Raspberry Pi in every source


def test_blocklist_matching(tmp_path):
    (tmp_path / 'custom.txt').write_text('# test\n203.0.113.7\n198.51.100.0/24 ; drop\nbad.example\n')
    bl = enrich.Blocklist(str(tmp_path))
    assert bl.match_ip('203.0.113.7') == 'custom.txt'
    assert bl.match_ip('10.0.0.1') is None
    assert bl.match_domain('www.bad.example') == 'custom.txt'
    assert bl.match_domain('good.example') is None


def test_geoip_without_database_is_empty():
    if not os.path.exists(os.path.join(config.DATA_DIR, 'dbip-country-lite.mmdb')):
        assert enrich.geoip('8.8.8.8') == {}
    assert enrich.geoip('192.168.1.1') == {}
