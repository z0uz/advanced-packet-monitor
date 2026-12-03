#!/bin/bash
# Passive Network Monitor - Monitors traffic WITHOUT disrupting network
# Uses promiscuous mode only - no ARP poisoning

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║        PASSIVE NETWORK MONITOR - SAFE MODE                    ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "❌ Must run with sudo"
    echo "   Run: sudo ./start_passive_monitor.sh"
    exit 1
fi

INTERFACE="${1:-wlan0}"
echo "🔧 Network Interface: $INTERFACE"
echo ""

# Get gateway
GATEWAY=$(ip route | grep default | awk '{print $3}')
echo "🌐 Gateway/Router: $GATEWAY"
echo ""

# Enable promiscuous mode on interface (passive sniffing)
echo "📡 Enabling promiscuous mode..."
ip link set $INTERFACE promisc on
echo "✅ Promiscuous mode enabled"
echo ""

# Kill any existing monitors
pkill -f advanced_packet_monitor 2>/dev/null
sleep 1

# Start Advanced Monitor (passive mode - no MITM)
echo "🔍 Starting Passive Packet Monitor..."
python3 advanced_packet_monitor.py -i $INTERFACE -p 9000 > /tmp/advanced_monitor.log 2>&1 &
MONITOR_PID=$!
sleep 3

if ps -p $MONITOR_PID > /dev/null; then
    echo "✅ Monitor running (PID: $MONITOR_PID)"
else
    echo "❌ Failed to start monitor"
    cat /tmp/advanced_monitor.log
    exit 1
fi
echo ""

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║                    🎉 SYSTEM READY 🎉                          ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""
echo "📊 Open your browser to:"
echo "   → http://localhost:9000"
echo ""
echo "🔍 What you'll see:"
echo "   ✓ Traffic from YOUR machine (full details)"
echo "   ✓ Broadcast/multicast traffic from all devices"
echo "   ✓ DNS queries (if on same subnet)"
echo "   ✓ ARP requests from all devices"
echo ""
echo "⚠️  PASSIVE MODE:"
echo "   • Does NOT disrupt other devices"
echo "   • Other devices stay connected normally"
echo "   • Limited visibility into encrypted traffic from other devices"
echo ""
echo "💡 For FULL network visibility without disruption:"
echo "   • Configure your router to mirror traffic to this machine"
echo "   • Or use a managed switch with port mirroring"
echo ""
echo "🛑 To stop:"
echo "   Press Ctrl+C or run: sudo pkill -f advanced_packet"
echo ""
echo "════════════════════════════════════════════════════════════════"
echo ""

# Cleanup function
cleanup() {
    echo ""
    echo "🛑 Stopping services..."
    kill $MONITOR_PID 2>/dev/null
    ip link set $INTERFACE promisc off 2>/dev/null
    echo "✅ Cleanup complete"
    exit 0
}

trap cleanup SIGINT SIGTERM

# Keep script running
echo "📡 Monitoring... (Press Ctrl+C to stop)"
echo ""
tail -f /tmp/advanced_monitor.log
