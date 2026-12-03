#!/bin/bash
# Safe Network Monitor - Uses TP-Link USB adapter for monitoring
# Automatically restores normal WiFi when you quit (Ctrl+C)
#
# Usage: sudo ./monitor.sh

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}╔════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║          NETWORK MONITOR - Safe Auto-Cleanup Mode              ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check root
if [ "$EUID" -ne 0 ]; then 
    echo -e "${RED}❌ Must run with sudo${NC}"
    echo "   Run: sudo ./monitor.sh"
    exit 1
fi

# Configuration
USB_ADAPTER="wlan1"
MAIN_WIFI="wlan0"
MONITOR_PORT="9000"

# Find the TP-Link adapter
echo -e "${YELLOW}🔍 Looking for TP-Link USB adapter...${NC}"
if ! ip link show $USB_ADAPTER &>/dev/null; then
    echo -e "${RED}❌ USB adapter ($USB_ADAPTER) not found!${NC}"
    echo "   Please plug in your TP-Link adapter"
    exit 1
fi

# Get current WiFi connection info to restore later
CURRENT_SSID=$(nmcli -t -f active,ssid dev wifi | grep '^yes' | cut -d: -f2)
echo -e "${GREEN}✅ Main WiFi: $CURRENT_SSID (will be restored on exit)${NC}"
echo -e "${GREEN}✅ USB Adapter: $USB_ADAPTER${NC}"
echo ""

# Cleanup function - ALWAYS runs on exit
cleanup() {
    echo ""
    echo -e "${YELLOW}🛑 Stopping monitor and restoring network...${NC}"
    
    # Kill the monitor
    pkill -f "python3.*advanced_packet_monitor" 2>/dev/null || true
    
    # Stop monitor mode on USB adapter
    airmon-ng stop $USB_ADAPTER 2>/dev/null || true
    ip link set $USB_ADAPTER down 2>/dev/null || true
    iw dev $USB_ADAPTER set type managed 2>/dev/null || true
    ip link set $USB_ADAPTER up 2>/dev/null || true
    
    # Restart NetworkManager to restore connections
    systemctl restart NetworkManager
    sleep 2
    
    # Reconnect to WiFi if needed
    if [ -n "$CURRENT_SSID" ]; then
        echo -e "${YELLOW}📡 Reconnecting to $CURRENT_SSID...${NC}"
        nmcli device wifi connect "$CURRENT_SSID" 2>/dev/null || true
        sleep 2
    fi
    
    # Verify connection
    if ping -c 1 8.8.8.8 &>/dev/null; then
        echo -e "${GREEN}✅ Internet connection restored!${NC}"
    else
        echo -e "${YELLOW}⚠️  Reconnecting...${NC}"
        systemctl restart NetworkManager
        sleep 3
    fi
    
    echo -e "${GREEN}✅ Cleanup complete${NC}"
    exit 0
}

# Set trap for cleanup on ANY exit (Ctrl+C, error, normal exit)
trap cleanup EXIT SIGINT SIGTERM SIGHUP

# Get the channel of main WiFi (to monitor same channel)
CHANNEL=$(iw dev $MAIN_WIFI info 2>/dev/null | grep channel | awk '{print $2}')
if [ -z "$CHANNEL" ]; then
    CHANNEL=7
    echo -e "${YELLOW}⚠️  Could not detect channel, using default: $CHANNEL${NC}"
fi

# Check if 5GHz - USB adapter only supports 2.4GHz
if [ "$CHANNEL" -gt 14 ]; then
    echo -e "${YELLOW}⚠️  Your WiFi is on 5GHz (channel $CHANNEL)${NC}"
    echo -e "${YELLOW}   USB adapter only supports 2.4GHz (channels 1-14)${NC}"
    echo -e "${YELLOW}   Will monitor channel 7 (common 2.4GHz channel)${NC}"
    CHANNEL=7
fi

echo -e "${GREEN}📡 Will monitor channel: $CHANNEL${NC}"
echo ""

# Enable monitor mode on USB adapter
echo -e "${YELLOW}🔧 Enabling monitor mode on $USB_ADAPTER...${NC}"

# Make sure the right driver is loaded
modprobe -r rtl8xxxu 2>/dev/null || true
modprobe 8188eu 2>/dev/null || true
sleep 1

# Put into monitor mode
ip link set $USB_ADAPTER down
iw dev $USB_ADAPTER set type monitor
ip link set $USB_ADAPTER up
iw dev $USB_ADAPTER set channel $CHANNEL 2>/dev/null || true

# Verify monitor mode
MODE=$(iw dev $USB_ADAPTER info 2>/dev/null | grep type | awk '{print $2}')
if [ "$MODE" != "monitor" ]; then
    echo -e "${RED}❌ Failed to enable monitor mode${NC}"
    exit 1
fi

echo -e "${GREEN}✅ Monitor mode enabled on channel $CHANNEL${NC}"
echo ""

# Start the packet monitor
echo -e "${YELLOW}🔍 Starting Network Monitor...${NC}"
cd "$(dirname "$0")"
python3 advanced_packet_monitor.py -i $USB_ADAPTER -p $MONITOR_PORT &
MONITOR_PID=$!
sleep 3

if ps -p $MONITOR_PID > /dev/null; then
    echo -e "${GREEN}✅ Monitor running (PID: $MONITOR_PID)${NC}"
else
    echo -e "${RED}❌ Monitor failed to start${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║                    🎉 READY 🎉                                 ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "📊 Dashboard: ${GREEN}http://localhost:$MONITOR_PORT${NC}"
echo ""
echo -e "📡 Monitoring channel $CHANNEL (2.4GHz)"
echo ""
echo -e "${YELLOW}🛑 Press Ctrl+C to stop and restore normal WiFi${NC}"
echo ""

# Wait for the monitor process
wait $MONITOR_PID
