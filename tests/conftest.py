import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
# isolate all state (history db, reports, blocklists) from the user's real data dir
os.environ['NETMON_DATA_DIR'] = tempfile.mkdtemp(prefix='netmon-test-')
DEMO = os.path.join(ROOT, 'samples', 'demo.pcap')
