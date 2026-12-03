"""Lightweight live TCP reassembly: rebuilds HTTP headers and TLS ClientHellos that span several packets"""
import re
import struct
from collections import OrderedDict

from netmon import config

HTTP_START = re.compile(rb'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND) [^ ]+ HTTP/1\.[01]\r?\n|^HTTP/1\.[01] \d{3}')
CL_RE = re.compile(rb'\r\ncontent-length:\s*(\d+)', re.I)
CHUNKED_RE = re.compile(rb'\r\ntransfer-encoding:[^\r\n]*chunked', re.I)
MAX_OOO = 32


class _Dir:
    __slots__ = ('next_seq', 'buf', 'ooo', 'kind', 'pos', 'done', 'skip')

    def __init__(self):
        self.next_seq = None
        self.buf = bytearray()
        self.ooo = {}
        self.kind = None   # 'http' | 'tls' | 'other'
        self.pos = 0       # parse offset into buf
        self.done = False
        self.skip = 0      # body bytes still to discard (HTTP bodies are not buffered)


class StreamAssembler:
    def __init__(self, max_streams=None, max_buffer=None):
        self.max_streams = max_streams or config.MAX_STREAMS
        self.max_buffer = max_buffer or config.MAX_STREAM_BUFFER
        self.dirs = OrderedDict()

    def __len__(self):
        return len(self.dirs)

    def feed(self, key, seq, payload, flags=''):
        """Add a TCP segment for direction `key` = (src, sport, dst, dport).
        Returns (http_header_blocks, sni) newly completed by this segment."""
        if 'R' in flags or 'F' in flags:
            d = self.dirs.pop(key, None)
            if d is None or not payload:
                return [], None
            self.dirs[key] = d  # handle the final data, dropped next time
        d = self.dirs.get(key)
        if d is None:
            if not payload:
                return [], None
            d = self.dirs[key] = _Dir()
            if len(self.dirs) > self.max_streams:
                self.dirs.popitem(last=False)
        else:
            self.dirs.move_to_end(key)
        if not payload:
            return [], None

        if d.next_seq is None or (d.kind in (None, 'other') and HTTP_START.match(payload)):
            d.__init__()
            d.next_seq = seq
        if d.done:
            return [], None
        self._insert(d, seq, payload)
        if d.kind is None:
            d.kind = self._detect(d.buf)
        out = ([], None)
        if d.kind == 'http':
            out = (self._http(d), None)
        elif d.kind == 'tls':
            out = ([], self._tls(d))
        if 'R' in flags or 'F' in flags:
            self.dirs.pop(key, None)
        return out

    def _insert(self, d, seq, payload):
        delta = (seq - d.next_seq) & 0xFFFFFFFF
        if delta == 0:
            self._append(d, payload)
        elif delta < 0x80000000:          # future segment
            if d.kind == 'http' and HTTP_START.match(payload):
                # data before a new HTTP message was lost: resync on the message start
                d.buf.clear()
                d.pos = d.skip = 0
                d.ooo = {s: p for s, p in d.ooo.items() if ((s - seq) & 0xFFFFFFFF) < 0x80000000}
                d.next_seq = seq
                self._append(d, payload)
            elif d.skip and delta <= d.skip:
                # the gap is body we would discard anyway
                d.skip -= delta
                d.next_seq = seq
                self._append(d, payload)
            else:
                if len(d.ooo) < MAX_OOO:
                    d.ooo[seq] = payload
                return
        else:                             # retransmission / overlap
            back = (d.next_seq - seq) & 0xFFFFFFFF
            if back < len(payload):
                self._append(d, payload[back:])
            return
        while d.next_seq in d.ooo:
            self._append(d, d.ooo.pop(d.next_seq))

    def _append(self, d, data):
        d.next_seq = (d.next_seq + len(data)) & 0xFFFFFFFF
        if d.skip:
            n = min(d.skip, len(data))
            d.skip -= n
            data = data[n:]
        room = self.max_buffer - len(d.buf)
        if room > 0:
            d.buf += data[:room]
        if len(d.buf) >= self.max_buffer and d.kind != 'http':
            d.done = True

    @staticmethod
    def _detect(buf):
        head = bytes(buf[:64])
        if HTTP_START.match(head):
            return 'http'
        if b'\n' not in buf[:8192] and re.match(rb'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|HTTP/)', head):
            return None   # HTTP start line split across segments: wait for more
        if len(buf) >= 3 and buf[0] == 0x16 and buf[1] == 0x03:
            return 'tls'
        return 'other'

    def _http(self, d):
        msgs = []
        while not d.done:
            end = d.buf.find(b'\r\n\r\n', d.pos)
            if end < 0:
                if len(d.buf) >= self.max_buffer:
                    d.done = True
                break
            head = bytes(d.buf[d.pos:end + 4])
            if not HTTP_START.match(head):
                # lost sync (e.g. body we could not size): look for the next message start
                m = re.search(rb'(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ \r\n]+ HTTP/1\.[01]\r\n|HTTP/1\.[01] \d{3} ',
                              bytes(d.buf[d.pos:]))
                if not m:
                    d.pos = len(d.buf)
                    break
                d.pos += m.start()
                continue
            msgs.append(head)
            cl = CL_RE.search(head)
            if CHUNKED_RE.search(head):
                d.pos = end + 4
                term = d.buf.find(b'\r\n0\r\n\r\n', d.pos)
                d.pos = term + 7 if term >= 0 else len(d.buf)
            else:
                d.pos = end + 4 + (int(cl.group(1)) if cl else 0)
            if d.pos >= len(d.buf):
                d.skip = d.pos - len(d.buf)
                d.buf.clear()
                d.pos = 0
                break
        return msgs

    def _tls(self, d):
        if len(d.buf) < 5:
            return None
        rec_len = struct.unpack('!H', bytes(d.buf[3:5]))[0]
        if len(d.buf) < 5 + rec_len and len(d.buf) < self.max_buffer:
            return None
        rec = bytes(d.buf[:5 + rec_len])
        d.done = True
        d.buf = bytearray()
        return sni_from_client_hello(rec)

def sni_from_client_hello(rec):
    """SNI from a full TLS record containing a ClientHello (None if absent/not a ClientHello)"""
    try:
        if len(rec) < 9 or rec[0] != 0x16 or rec[5] != 0x01:
            return None
        p = 9 + 2 + 32
        p += 1 + rec[p]                                       # session id
        p += 2 + struct.unpack('!H', rec[p:p + 2])[0]         # cipher suites
        p += 1 + rec[p]                                       # compression
        end = p + 2 + struct.unpack('!H', rec[p:p + 2])[0]
        p += 2
        while p + 4 <= min(end, len(rec)):
            et, el = struct.unpack('!HH', rec[p:p + 4])
            p += 4
            if et == 0 and p + 5 <= len(rec):
                nl = struct.unpack('!H', rec[p + 3:p + 5])[0]
                if rec[p + 2] == 0:
                    return rec[p + 5:p + 5 + nl].decode('ascii', errors='replace')
            p += el
    except (IndexError, struct.error, UnicodeError):
        pass
    return None
