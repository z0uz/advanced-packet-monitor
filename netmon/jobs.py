"""Background PCAP analysis jobs with progress tracking and report retention"""
import json
import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from netmon import config, pcap_analyzer

ID_RE = re.compile(r'[0-9a-f]{32}')


class JobManager:
    def __init__(self, report_dir=None, workers=2, ttl_hours=None):
        self.dir = report_dir or config.REPORT_DIR
        self.ttl = (config.REPORT_TTL_HOURS if ttl_hours is None else ttl_hours) * 3600
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='pcap-job')
        self.jobs = {}
        self.lock = threading.Lock()
        os.makedirs(self.dir, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self._load_existing()
        threading.Thread(target=self._janitor, daemon=True, name='report-janitor').start()

    # -- persistence of job metadata next to the reports, so downloads survive restarts
    def _meta_path(self, jid):
        return os.path.join(self.dir, jid + '.json')

    def _save_meta(self, job):
        keep = {k: v for k, v in job.items() if k not in ('src',)}
        try:
            with open(self._meta_path(job['id']), 'w') as f:
                json.dump(keep, f)
        except OSError:
            pass

    def _load_existing(self):
        for fn in os.listdir(self.dir):
            if fn.endswith('.json') and ID_RE.fullmatch(fn[:-5]):
                try:
                    with open(os.path.join(self.dir, fn)) as f:
                        job = json.load(f)
                except (OSError, ValueError):
                    continue
                if job.get('status') in ('queued', 'running'):
                    job.update(status='error', error='interrupted by restart')
                self.jobs[job['id']] = job

    # -- public API
    def submit(self, src, name, opts, bpf=None, delete_src=True):
        jid = uuid.uuid4().hex
        job = {'id': jid, 'name': name, 'status': 'queued', 'progress': 0.0, 'stage': 'queued',
               'created': datetime.now().isoformat(timespec='seconds'), 'created_ts': time.time(),
               'path': os.path.join(self.dir, jid + '.txt'), 'size': 0, 'error': None, 'summary': None,
               'src': src}
        with self.lock:
            self.jobs[jid] = job
        self.pool.submit(self._run, job, opts, bpf, delete_src)
        return job

    def get(self, jid):
        if not ID_RE.fullmatch(jid or ''):
            return None
        with self.lock:
            return self.jobs.get(jid)

    def public(self, job, with_summary=False):
        d = {k: job[k] for k in ('id', 'name', 'status', 'progress', 'stage', 'created', 'size', 'error')}
        if with_summary:
            d['summary'] = job.get('summary')
        return d

    def list(self):
        with self.lock:
            jobs = sorted(self.jobs.values(), key=lambda j: j.get('created_ts', 0), reverse=True)
        return [self.public(j) for j in jobs]

    def delete(self, jid):
        with self.lock:
            job = self.jobs.pop(jid, None)
        if job:
            for p in (job['path'], self._meta_path(jid)):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        return job is not None

    def wait(self, jid, timeout=None):
        end = time.time() + timeout if timeout else None
        while True:
            job = self.get(jid)
            if not job or job['status'] in ('done', 'error'):
                return job
            if end and time.time() > end:
                return job
            time.sleep(0.05)

    # -- internals
    def _run(self, job, opts, bpf, delete_src):
        def progress(pct, msg):
            job['progress'] = round(pct, 1)
            job['stage'] = msg
        job['status'] = 'running'
        try:
            with open(job['path'], 'w', encoding='utf-8', errors='replace') as out:
                job['summary'] = pcap_analyzer.analyze_pcap(job['src'], out, filter_bpf=bpf, display_name=job['name'],
                                                            progress=progress, **opts)
            job.update(status='done', progress=100.0, stage='done')
        except (Exception, SystemExit) as e:
            job.update(status='error', error=f'analysis failed: {e}', stage='error')
        finally:
            try:
                job['size'] = os.path.getsize(job['path'])
            except OSError:
                pass
            if delete_src:
                try:
                    os.unlink(job['src'])
                except OSError:
                    pass
            self._save_meta(job)

    def cleanup(self):
        if self.ttl <= 0:
            return 0
        cutoff = time.time() - self.ttl
        removed = 0
        with self.lock:
            old = [j for j in self.jobs.values()
                   if j.get('created_ts', 0) < cutoff and j['status'] in ('done', 'error')]
        for j in old:
            removed += self.delete(j['id'])
        # stray files (uploads from crashed runs, live exports)
        with self.lock:
            known = set(self.jobs)
        for fn in os.listdir(self.dir):
            p = os.path.join(self.dir, fn)
            try:
                if fn.split('.')[0] not in known and os.path.getmtime(p) < cutoff:
                    os.unlink(p)
            except OSError:
                pass
        return removed

    def _janitor(self):
        while True:
            try:
                self.cleanup()
            except Exception:
                pass
            time.sleep(3600)
