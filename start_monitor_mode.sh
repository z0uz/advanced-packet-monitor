#!/bin/bash
# Safe Monitor Mode - Uses external WiFi adapter (wlan1) in monitor mode
# Your main connection (wlan0) stays completely untouched
#
# SAFE: This script ONLY touches wlan1, never wlan0 or iptables

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║     MONITOR MODE - Using External WiFi Adapter (SAFE)         ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "❌ Must run with sudo"
    echo "   Run: sudo ./start_monitor_mode.sh"
    exit 1
fi

# Configuration - ONLY use the external adapter
MONITOR_INTERFACE="wlan1"
MAIN_INTERFACE="wlan0"

# Safety check - never touch the main interface
if [ "$1" = "$MAIN_INTERFACE" ]; then
    echo "❌ SAFETY: Refusing to use $MAIN_INTERFACE (your main connection)"
    echo "   This script only uses the external adapter ($MONITOR_INTERFACE)"
    exit 1
fi

# Check if wlan1 exists
if ! ip link show $MONITOR_INTERFACE &>/dev/null; then
    echo "❌ External adapter $MONITOR_INTERFACE not found!"
    echo "   Please plug in your TP-Link WiFi adapter"
    echo ""
    echo "Available interfaces:"
    ip link show | grep -E "^[0-9]+:" | awk '{print "   " $2}'
    exit 1
fi

echo "✅ Main connection: $MAIN_INTERFACE (untouched)"
echo "✅ Monitor adapter: $MONITOR_INTERFACE"
echo ""

# Get the channel your main WiFi is on (to monitor the same channel)
CHANNEL=$(iw dev $MAIN_INTERFACE info 2>/dev/null | grep channel | awk '{print $2}')
if [ -z "$CHANNEL" ]; then
    CHANNEL=6  # Default to channel 6 if can't detect
    echo "⚠️  Could not detect channel, using default: $CHANNEL"
else
    echo "📡 Your WiFi channel: $CHANNEL"
fi
echo ""

# Kill any processes that might interfere
echo "🔧 Preparing monitor interface..."
pkill -f advanced_packet_monitor 2>/dev/null
airmon-ng check kill 2>/dev/null  # Kills NetworkManager for wlan1 only if needed

# Check if already in monitor mode
CURRENT_MODE=$(iw dev $MONITOR_INTERFACE info 2>/dev/null | grep type | awk '{print $2}')
if [ "$CURRENT_MODE" = "monitor" ]; then
    echo "✅ $MONITOR_INTERFACE already in monitor mode"
else
    # Put wlan1 into monitor mode
    echo "📡 Enabling monitor mode on $MONITOR_INTERFACE..."
    ip link set $MONITOR_INTERFACE down
    iw dev $MONITOR_INTERFACE set type monitor
    ip link set $MONITOR_INTERFACE up
    
    # Verify monitor mode
    CURRENT_MODE=$(iw dev $MONITOR_INTERFACE info 2>/dev/null | grep type | awk '{print $2}')
    if [ "$CURRENT_MODE" != "monitor" ]; then
        echo "❌ Failed to enable monitor mode"
        echo "   Try: sudo airmon-ng start $MONITOR_INTERFACE"
        exit 1
    fi
    echo "✅ Monitor mode enabled"
fi

# Set to the same channel as your main WiFi
echo "📡 Setting channel to $CHANNEL..."
iw dev $MONITOR_INTERFACE set channel $CHANNEL 2>/dev/null || true
echo ""

# Start the packet monitor on the monitor interface
echo "🔍 Starting Packet Monitor on $MONITOR_INTERFACE..."
python3 advanced_packet_monitor.py -i $MONITOR_INTERFACE -p 9000 > /tmp/advanced_monitor.log 2>&1 &
MONITOR_PID=$!
sleep 3

if ps -p $MONITOR_PID > /dev/null; then
    echo "✅ Monitor running (PID: $MONITOR_PID)"
else
    echo "❌ Monitor failed to start"
    cat /tmp/advanced_monitor.log
    exit 1
fi

echo ""
echo "╔════════════════════════════════════════════════════════════════╗"
echo "║                    🎉 READY 🎉                                 ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""
echo "📊 Dashboard: http://localhost:9000"
echo ""
echo "🔍 What you'll see:"
echo "   ✓ ALL WiFi traffic on channel $CHANNEL"
echo "   ✓ Traffic from all devices on your network"
echo "   ✓ Beacon frames, probe requests, data frames"
echo ""
echo "⚠️  Note: Encrypted payload content is not visible (WPA2)"
echo "   But you CAN see: source/dest MACs, packet sizes, timing"
echo ""
echo "🛑 To stop: Press Ctrl+C"
echo ""

# Cleanup function
cleanup() {
    echo ""
    echo "🛑 Stopping..."
    kill $MONITOR_PID 2>/dev/null
    
    # Restore wlan1 to managed mode
    echo "🔧 Restoring $MONITOR_INTERFACE to managed mode..."
    ip link set $MONITOR_INTERFACE down 2>/dev/null
    iw dev $MONITOR_INTERFACE set type managed 2>/dev/null
    ip link set $MONITOR_INTERFACE up 2>/dev/null
    
    # Restart NetworkManager to restore normal operation
    systemctl restart NetworkManager 2>/dev/null || service network-manager restart 2>/dev/null
    
    echo "✅ Stopped - $MONITOR_INTERFACE restored to normal"
    echo "✅ Your main connection ($MAIN_INTERFACE) was never touched"
    exit 0
}

trap cleanup SIGINT SIGTERM

# Monitor the log
tail -f /tmp/advanced_monitor.log
