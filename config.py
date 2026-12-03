"""Configuration settings for network monitor"""

# Network settings
DEFAULT_INTERFACE = None  # None = auto-detect, or specify like 'eth0', 'wlan0'
PROMISCUOUS_MODE = True

# Capture settings
PACKET_COUNT = 0  # 0 = infinite
CAPTURE_FILTER = ""  # BPF filter, empty = capture all

# Storage settings
MAX_CONNECTIONS = 10000  # Maximum connections to store in memory
CLEANUP_INTERVAL = 300  # Cleanup old connections every 5 minutes
CONNECTION_TIMEOUT = 600  # Consider connection inactive after 10 minutes

# Dashboard settings
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
DEBUG_MODE = False

# Display settings
TOP_TALKERS_COUNT = 20
REFRESH_INTERVAL = 5  # seconds

# Device identification
KNOWN_DEVICES = {
    # Add your devices here for easier identification
    # "MAC_ADDRESS": "Device Name"
    # Example:
    # "aa:bb:cc:dd:ee:ff": "iPhone",
    # "11:22:33:44:55:66": "Windows PC",
}

# Protocol ports for identification
COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    5353: "MDNS",
    8080: "HTTP-ALT",
}
