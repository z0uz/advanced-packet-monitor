#!/bin/bash
# Check if network monitor is working properly

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║              NETWORK MONITOR STATUS CHECK                      ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

# Check ettercap
echo "🕵️  Checking MITM (ettercap)..."
if ps aux | grep -v grep | grep ettercap > /dev/null; then
    echo "   ✅ ettercap is running"
    ps aux | grep -v grep | grep ettercap | awk '{print "   PID:", $2, "CPU:", $3"%"}'
else
    echo "   ❌ ettercap is NOT running"
    echo "   → Start with: sudo ettercap -T -q -i wlan0 -M arp:remote /192.168.178.1// /192.168.178.0-255//"
fi
echo ""

# Check advanced monitor
echo "🔍 Checking Advanced Monitor..."
if ps aux | grep -v grep | grep advanced_packet_monitor > /dev/null; then
    echo "   ✅ Advanced monitor is running"
    ps aux | grep -v grep | grep advanced_packet_monitor | awk '{print "   PID:", $2, "CPU:", $3"%"}'
else
    echo "   ❌ Advanced monitor is NOT running"
    echo "   → Start with: sudo python3 advanced_packet_monitor.py -i wlan0 -p 9000"
fi
echo ""

# Check IP forwarding
echo "📡 Checking IP forwarding..."
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" = "1" ]; then
    echo "   ✅ IP forwarding is enabled"
else
    echo "   ❌ IP forwarding is disabled"
    echo "   → Enable with: sudo sysctl -w net.ipv4.ip_forward=1"
fi
echo ""

# Check web server
echo "🌐 Checking web server..."
if curl -s http://localhost:9000 > /dev/null 2>&1; then
    echo "   ✅ Web server is responding on port 9000"
else
    echo "   ❌ Web server is NOT responding"
    echo "   → Check if monitor is running"
fi
echo ""

# Check API
echo "📊 Checking API..."
RESPONSE=$(curl -s http://localhost:9000/api/full-stats 2>/dev/null)
if [ ! -z "$RESPONSE" ]; then
    PACKET_COUNT=$(echo $RESPONSE | grep -o '"total_packets":[0-9]*' | cut -d: -f2)
    DEVICE_COUNT=$(echo $RESPONSE | python3 -c "import sys, json; data=json.load(sys.stdin); print(len(data['devices']))" 2>/dev/null || echo "0")
    echo "   ✅ API is working"
    echo "   📦 Total packets captured: $PACKET_COUNT"
    echo "   📱 Devices detected: $DEVICE_COUNT"
else
    echo "   ❌ API is NOT responding"
fi
echo ""

# Check network interface
echo "🔌 Checking network interface..."
INTERFACE="wlan0"
if ip link show $INTERFACE > /dev/null 2>&1; then
    STATUS=$(ip link show $INTERFACE | grep -o "state [A-Z]*" | cut -d' ' -f2)
    IP=$(ip addr show $INTERFACE | grep "inet " | awk '{print $2}' | cut -d/ -f1)
    echo "   ✅ Interface $INTERFACE exists"
    echo "   Status: $STATUS"
    echo "   IP: $IP"
else
    echo "   ❌ Interface $INTERFACE not found"
    echo "   Available interfaces:"
    ip link show | grep "^[0-9]" | awk '{print "      -", $2}' | sed 's/:$//'
fi
echo ""

# Summary
echo "╔════════════════════════════════════════════════════════════════╗"
echo "║                         SUMMARY                                ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

ALL_OK=true

if ! ps aux | grep -v grep | grep ettercap > /dev/null; then
    echo "❌ MITM not running - you won't see other devices' traffic"
    ALL_OK=false
fi

if ! ps aux | grep -v grep | grep advanced_packet_monitor > /dev/null; then
    echo "❌ Monitor not running - no packet capture"
    ALL_OK=false
fi

if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != "1" ]; then
    echo "❌ IP forwarding disabled - MITM won't work"
    ALL_OK=false
fi

if $ALL_OK; then
    echo "✅ Everything is running correctly!"
    echo ""
    echo "🌐 Open your browser to: http://localhost:9000"
    echo ""
    echo "💡 If packets aren't showing:"
    echo "   1. Hard refresh browser (Ctrl+Shift+R)"
    echo "   2. Check browser console (F12) for errors"
    echo "   3. Wait 10-20 seconds for devices to generate traffic"
else
    echo ""
    echo "🔧 To fix, run:"
    echo "   sudo ./start_complete_monitor.sh"
fi
echo ""
