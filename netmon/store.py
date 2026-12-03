"""SQLite persistence: devices, alerts, DNS queries, HTTP requests and visited sites survive restarts"""
import logging
import os
import queue
import sqlite3
import threading
import time

from netmon import config
from netmon.state import monitor_data

log = logging.getLogger('netmon.store')
MAX_SITES = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (key TEXT PRIMARY KEY, ip TEXT, mac TEXT, name TEXT, vendor TEXT,
    first_seen TEXT, last_seen TEXT, packets INTEGER, bytes INTEGER);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, ts TEXT, type TEXT, severity TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS dns (id INTEGER PRIMARY KEY, ts TEXT, client TEXT, domain TEXT);
CREATE TABLE IF NOT EXISTS http (id INTEGER PRIMARY KEY, ts TEXT, src TEXT, dst TEXT, kind TEXT, method TEXT,
    host TEXT, path TEXT, status TEXT, user_agent TEXT);
CREATE TABLE IF NOT EXISTS sites (domain TEXT PRIMARY KEY, type TEXT, count INTEGER, last_seen TEXT);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS dns_domain ON dns(domain);
CREATE INDEX IF NOT EXISTS http_host ON http(host);
"""
HISTORY = {
    'alerts': ('alerts', ['ts', 'type', 'severity', 'message'], ['type', 'message'], 'ts'),
    'dns': ('dns', ['ts', 'client', 'domain'], ['client', 'domain'], 'ts'),
    'http': ('http', ['ts', 'src', 'dst', 'kind', 'method', 'host', 'path', 'status', 'user_agent'],
             ['src', 'dst', 'host', 'path', 'user_agent'], 'ts'),
    'devices': ('devices', ['ip', 'mac', 'name', 'vendor', 'first_seen', 'last_seen', 'packets', 'bytes'],
                ['ip', 'mac', 'name', 'vendor'], 'last_seen'),
    'sites': ('sites', ['domain', 'type', 'count', 'last_seen'], ['domain'], 'last_seen'),
}


class Store:
    def __init__(self, path=None):
        self.path = path or config.DB_PATH
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.q = queue.Queue(maxsize=50000)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db_lock = threading.Lock()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # called from the capture thread: never blocks on disk
    def enqueue(self, kind, item):
        try:
            self.q.put_nowait((kind, item))
        except queue.Full:
            pass

    def flush(self):
        rows = {'alert': [], 'dns': [], 'http': []}
        while True:
            try:
                kind, item = self.q.get_nowait()
            except queue.Empty:
                break
            rows[kind].append(item)
        with monitor_data['lock']:
            devices = [dict(d) for d in monitor_data['devices'].values()]
            sites = monitor_data['visited_sites']
            if len(sites) > MAX_SITES:
                for dom, _ in sorted(sites.items(), key=lambda kv: kv[1]['last_seen'] or '')[:len(sites) - MAX_SITES]:
                    del sites[dom]
            site_rows = [(d, v['type'], v['count'], v['last_seen']) for d, v in sites.items()]
        from netmon.enrich import vendor
        with self.db_lock, self.db:
            self.db.executemany('INSERT INTO alerts(ts,type,severity,message) VALUES (?,?,?,?)',
                                [(a.get('timestamp'), a.get('type'), a.get('severity'), a.get('message')) for a in rows['alert']])
            self.db.executemany('INSERT INTO dns(ts,client,domain) VALUES (?,?,?)', rows['dns'])
            self.db.executemany('INSERT INTO http(ts,src,dst,kind,method,host,path,status,user_agent) VALUES (?,?,?,?,?,?,?,?,?)',
                                rows['http'])
            self.db.executemany(
                'INSERT INTO devices VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET ip=excluded.ip, '
                'mac=excluded.mac, name=excluded.name, vendor=excluded.vendor, last_seen=excluded.last_seen, '
                'packets=excluded.packets, bytes=excluded.bytes',
                [(d.get('mac') if d.get('mac') not in (None, 'unknown') else d.get('ip'), d.get('ip'), d.get('mac'),
                  d.get('name'), vendor(d.get('mac')), d.get('first_seen'), d.get('last_seen'),
                  d.get('packets_sent', 0) + d.get('packets_received', 0),
                  d.get('bytes_sent', 0) + d.get('bytes_received', 0)) for d in devices])
            self.db.executemany('INSERT INTO sites VALUES (?,?,?,?) ON CONFLICT(domain) DO UPDATE SET '
                                'type=excluded.type, count=excluded.count, last_seen=excluded.last_seen', site_rows)

    def restore(self):
        """Load recent alerts and visited sites back into the dashboard after a restart"""
        with self.db_lock:
            alerts = self.db.execute('SELECT ts,type,severity,message FROM alerts ORDER BY id DESC LIMIT 50').fetchall()
            sites = self.db.execute('SELECT domain,type,count,last_seen FROM sites ORDER BY last_seen DESC LIMIT 500').fetchall()
        with monitor_data['lock']:
            for ts, typ, sev, msg in reversed(alerts):
                monitor_data['alerts'].append({'timestamp': ts, 'type': typ, 'severity': sev, 'message': msg,
                                               'restored': True})
            for dom, typ, cnt, last in sites:
                s = monitor_data['visited_sites'][dom]
                s.update(type=typ, count=cnt, last_seen=last)
        return len(alerts), len(sites)

    def search(self, kind, q='', limit=200, offset=0):
        table, cols, searchable, order = HISTORY[kind]
        sql = f'SELECT {",".join(cols)} FROM {table}'
        args = []
        if q:
            sql += ' WHERE ' + ' OR '.join(f'{c} LIKE ?' for c in searchable)
            args = [f'%{q}%'] * len(searchable)
        sql += f' ORDER BY {order} DESC LIMIT ? OFFSET ?'
        args += [max(1, min(int(limit), 2000)), max(0, int(offset))]
        with self.db_lock:
            return [dict(zip(cols, r)) for r in self.db.execute(sql, args).fetchall()]

    def run(self, interval=10):
        while True:
            time.sleep(interval)
            try:
                self.flush()
            except Exception:
                log.exception('history flush failed')


store = None


def start():
    global store
    if not config.PERSIST:
        return None
    store = Store()
    n_alerts, n_sites = store.restore()
    threading.Thread(target=store.run, daemon=True, name='store').start()
    print(f"[+] History database: {store.path} (restored {n_alerts} alerts, {n_sites} sites)")
    return store


def enqueue(kind, item):
    if store is not None:
        store.enqueue(kind, item)
