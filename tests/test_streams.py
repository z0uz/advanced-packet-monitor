from netmon.streams import StreamAssembler, sni_from_client_hello

KEY = ('10.0.0.1', 40000, '10.0.0.2', 80)
REQS = (b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nabcde"
        b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n")


def first_lines(msgs):
    return [m.split(b'\r\n')[0] for m in msgs]


def test_http_split_into_tiny_segments():
    s, out = StreamAssembler(), []
    for i in range(0, len(REQS), 7):
        out += s.feed(KEY, 1000 + i, REQS[i:i + 7])[0]
    assert first_lines(out) == [b'GET /a HTTP/1.1', b'POST /login HTTP/1.1', b'GET /b HTTP/1.1']


def test_out_of_order_and_retransmission():
    s, out = StreamAssembler(), []
    segs = [(1000 + i, REQS[i:i + 20]) for i in range(0, len(REQS), 20)]
    segs[1], segs[2] = segs[2], segs[1]
    segs.insert(3, segs[0])  # duplicate
    for seq, data in segs:
        out += s.feed(KEY, seq, data)[0]
    assert len(out) == 3


def test_large_body_is_skipped_not_buffered():
    body = b'x' * 50000
    data = b"POST /up HTTP/1.1\r\nContent-Length: 50000\r\n\r\n" + body + b"GET /after HTTP/1.1\r\n\r\n"
    s, out = StreamAssembler(max_buffer=4096), []
    for i in range(0, len(data), 1400):
        out += s.feed(KEY, i, data[i:i + 1400])[0]
    assert first_lines(out) == [b'POST /up HTTP/1.1', b'GET /after HTTP/1.1']


def client_hello(name):
    sni = name.encode()
    ext = b'\x00\x00' + (len(sni) + 5).to_bytes(2, 'big') + (len(sni) + 3).to_bytes(2, 'big') + b'\x00' + \
        len(sni).to_bytes(2, 'big') + sni
    ext += b'\x00\x15' + (1500).to_bytes(2, 'big') + b'\x00' * 1500  # padding: forces a multi-segment hello
    body = b'\x03\x03' + b'\x11' * 32 + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00' + len(ext).to_bytes(2, 'big') + ext
    hs = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x01' + len(hs).to_bytes(2, 'big') + hs


def test_sni_from_client_hello_split_over_segments():
    ch = client_hello('split.example.net')
    assert sni_from_client_hello(ch) == 'split.example.net'
    s, k = StreamAssembler(), ('10.0.0.1', 40001, '10.0.0.2', 443)
    assert s.feed(k, 1, ch[:1000]) == ([], None)
    assert s.feed(k, 1001, ch[1000:]) == ([], 'split.example.net')
