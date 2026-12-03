"""Runtime settings. Every value can be overridden with an environment variable."""
import json
import os


def _env(name, default, cast=str):
    v = os.environ.get(name)
    if v is None or v == '':
        return default
    try:
        return cast(v)
    except ValueError:
        return default


def _bool(v):
    return str(v).lower() in ('1', 'true', 'yes', 'on')


# Dashboard
HOST = _env('NETMON_HOST', '127.0.0.1')
PORT = _env('NETMON_PORT', 9000, int)
USERNAME = _env('NETMON_USER', 'admin')
PASSWORD = _env('NETMON_PASSWORD', '')          # empty = auto-generated when bound to a non-loopback address
NO_AUTH = _env('NETMON_NO_AUTH', False, _bool)  # explicit opt-out

# Storage
DATA_DIR = os.path.expanduser(_env('NETMON_DATA_DIR', '~/.local/share/netmon'))
DB_PATH = _env('NETMON_DB', os.path.join(DATA_DIR, 'netmon.db'))
REPORT_DIR = _env('NETMON_REPORT_DIR', os.path.join(DATA_DIR, 'reports'))
REPORT_TTL_HOURS = _env('NETMON_REPORT_TTL_HOURS', 24, float)
PERSIST = _env('NETMON_PERSIST', True, _bool)

# Capture limits
KEEP_PACKETS = _env('MONITOR_KEEP_PACKETS', 10000, int)
PCAP_MAX_UPLOAD_MB = _env('PCAP_MAX_UPLOAD_MB', 500, int)
MAX_CONNECTIONS = _env('NETMON_MAX_CONNECTIONS', 10000, int)
MAX_DNS_PER_IP = 200
SCAN_WINDOW = 60          # seconds
SCAN_PORT_THRESHOLD = 15  # distinct ports from one source to one target within SCAN_WINDOW
ALERT_COOLDOWN = 300      # seconds before the same alert may fire again
MAX_STREAMS = 2000        # live TCP streams tracked for reassembly
MAX_STREAM_BUFFER = 256 * 1024

# AI
OLLAMA_URL = _env('OLLAMA_URL', 'http://localhost:11434')
OLLAMA_MODEL = _env('OLLAMA_MODEL', 'qwen3-coder:480b-cloud')

# Enrichment
GEOIP_DB = _env('NETMON_GEOIP_DB', '')   # path to a MaxMind/DB-IP City or Country .mmdb
ASN_DB = _env('NETMON_ASN_DB', '')       # path to an ASN .mmdb
BLOCKLIST_DIR = _env('NETMON_BLOCKLIST_DIR', os.path.join(DATA_DIR, 'blocklists'))

# Friendly names for your own devices: {"aa:bb:cc:dd:ee:ff": "Laptop"}; also read from DATA_DIR/known_devices.json
KNOWN_DEVICES = {}
_kd = os.path.join(DATA_DIR, 'known_devices.json')
if os.path.exists(_kd):
    try:
        with open(_kd) as f:
            KNOWN_DEVICES.update({k.lower(): v for k, v in json.load(f).items()})
    except (OSError, ValueError):
        pass
