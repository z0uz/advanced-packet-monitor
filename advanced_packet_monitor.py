#!/usr/bin/env python3
"""
Advanced Packet Monitor - Complete Network Analysis
Shows EVERYTHING happening on your network with detailed statistics
"""

import json
import os
import re
import tempfile
import uuid
import ipaddress
from datetime import datetime, timedelta
from collections import deque, defaultdict
from threading import Thread, Lock
import time
import requests
from flask import Flask, render_template, jsonify, request, send_file
from flask_cors import CORS
from scapy.all import sniff, wrpcap, PcapReader, IPv6, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, Ether, ARP, ICMP, srp, RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11AssoReq, Dot11AssoResp, Dot11Elt
import binascii
import socket
import threading
import struct

import pcap_analyzer

app = Flask(__name__)
CORS(app)
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('PCAP_MAX_UPLOAD_MB', '500')) * 1024 * 1024

MAX_CONNECTIONS = 10000
MAX_DNS_PER_IP = 200
SCAN_WINDOW = 60          # seconds
SCAN_PORT_THRESHOLD = 15  # distinct ports from one source to one target within SCAN_WINDOW
ALERT_COOLDOWN = 300      # seconds before the same alert may fire again

# Global data storage
monitor_data = {
    'packets': deque(maxlen=200),  # Last 200 packets
    'connections': defaultdict(lambda: {
        'packets': 0,
        'bytes': 0,
        'first_seen': None,
        'last_seen': None,
        'protocols': set(),
        'ports': set(),
        'flags': []
    }),
    'devices': {},  # IP -> device info
    'dns_queries': defaultdict(list),  # IP -> [domains]
    'visited_sites': defaultdict(lambda: {'count': 0, 'last_seen': None, 'ips': set(), 'type': 'unknown'}), # Domain -> stats
    'http_requests': deque(maxlen=500),  # HTTP requests captured
    'protocols': defaultdict(int),
    'ports': defaultdict(int),
    'top_talkers': [],  # Devices by traffic volume
    'bandwidth': defaultdict(lambda: {'sent': 0, 'received': 0}),
    'alerts': deque(maxlen=50),  # Security alerts
    'activity_stream': deque(maxlen=500), # Human readable activity log - SOC-like feed
    'active_sessions': {}, # IP -> current service
    'ai_analysis': {
        'summary': 'Initializing AI analysis...',
        'threats': [],
        'insights': [],
        'last_update': None
    },
    'stats': {
        'total_packets': 0,
        'total_bytes': 0,
        'tcp': 0,
        'udp': 0,
        'icmp': 0,
        'dns': 0,
        'http': 0,
        'https': 0,
        'other': 0,
        'start_time': datetime.now()
    },
    'raw_packets': deque(maxlen=int(os.environ.get('MONITOR_KEEP_PACKETS', '10000'))),  # for PCAP export
    'lock': Lock()
}

# PCAP reports generated from the dashboard: id -> {'name', 'path', 'created'}
pcap_reports = {}
pcap_reports_lock = Lock()
PCAP_REPORT_DIR = os.path.join(tempfile.gettempdir(), 'network_monitor_reports')

# AI Analysis with Ollama
class AIAnalyzer:
    def __init__(self, ollama_url=os.environ.get('OLLAMA_URL', 'http://localhost:11434')):
        self.ollama_url = ollama_url
        self.model = os.environ.get('OLLAMA_MODEL', 'qwen3-coder:480b-cloud')
        self.last_analysis_time = None
        self.analysis_interval = 30  # Analyze every 30 seconds
        
    def check_ollama(self):
        """Check if Ollama is running"""
        try:
            response = requests.get(f"{self.ollama_url}/api/tags", timeout=2)
            return response.status_code == 200
        except:
            return False
    
    def analyze_traffic(self, data):
        """Analyze network traffic using Ollama"""
        if not self.check_ollama():
            return {
                'summary': '⚠️ Ollama not running. Start with: ollama serve',
                'threats': [],
                'insights': []
            }
        
        # Get recent alerts with details
        recent_alerts = list(data['alerts'])[-10:]
        alert_details = []
        for alert in recent_alerts:
            alert_details.append(f"- {alert['type']}: {alert['message']} (Severity: {alert['severity']})")
        
        # Prepare traffic summary for AI (simplified for faster response)
        summary = f"""Network Security Analysis:

Stats: {data['stats']['total_packets']} packets, {len(data['devices'])} devices, {len(data['alerts'])} alerts
Protocols: TCP={data['stats']['tcp']}, UDP={data['stats']['udp']}, DNS={data['stats']['dns']}, HTTPS={data['stats']['https']}

Alerts: {chr(10).join(alert_details[:3]) if alert_details else 'None'}

Provide brief analysis (max 150 words):
SUMMARY: [2 sentences on network status]
THREATS: [explain any security concerns]
RECOMMENDATIONS: [1-2 specific actions]
"""
        
        try:
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    'model': self.model,
                    'prompt': summary,
                    'stream': False,
                    'options': {
                        'temperature': 0.7,
                        'num_predict': 200  # Limit response length for faster generation
                    }
                },
                timeout=60  # Increased timeout to 60 seconds
            )
            
            if response.status_code == 200:
                result = response.json()
                analysis_text = result.get('response', 'No analysis available')
                
                # Parse structured response
                threats = []
                insights = []
                summary_text = analysis_text
                
                # Extract SUMMARY section
                if 'SUMMARY:' in analysis_text:
                    summary_start = analysis_text.find('SUMMARY:') + 8
                    summary_end = analysis_text.find('THREATS:', summary_start)
                    if summary_end == -1:
                        summary_end = analysis_text.find('RECOMMENDATIONS:', summary_start)
                    if summary_end != -1:
                        summary_text = analysis_text[summary_start:summary_end].strip()
                
                # Extract THREATS section
                if 'THREATS:' in analysis_text:
                    threats_start = analysis_text.find('THREATS:') + 8
                    threats_end = analysis_text.find('RECOMMENDATIONS:', threats_start)
                    if threats_end == -1:
                        threats_end = len(analysis_text)
                    threats_text = analysis_text[threats_start:threats_end].strip()
                    
                    # Split into individual threats
                    if threats_text and 'none detected' not in threats_text.lower():
                        # Split by newlines or periods
                        threat_lines = [t.strip() for t in threats_text.split('\n') if t.strip()]
                        threats = [t for t in threat_lines if len(t) > 10][:5]  # Max 5 threats
                
                # Extract RECOMMENDATIONS section
                if 'RECOMMENDATIONS:' in analysis_text:
                    rec_start = analysis_text.find('RECOMMENDATIONS:') + 16
                    rec_text = analysis_text[rec_start:].strip()
                    
                    # Split into individual recommendations
                    if rec_text:
                        rec_lines = [r.strip() for r in rec_text.split('\n') if r.strip()]
                        insights = [r for r in rec_lines if len(r) > 10][:5]  # Max 5 insights
                
                return {
                    'summary': summary_text[:400],  # Limit length
                    'threats': threats,
                    'insights': insights
                }
        except requests.exceptions.Timeout:
            return {
                'summary': '⏱️ AI analysis timed out. Model is slow. Try a faster model like "llama2:7b" or increase timeout.',
                'threats': [],
                'insights': ['Consider using: ollama pull llama2:7b']
            }
        except Exception as e:
            error_msg = str(e)
            if 'timeout' in error_msg.lower():
                return {
                    'summary': '⏱️ AI taking too long. Try: ollama pull llama2:7b (faster model)',
                    'threats': [],
                    'insights': []
                }
            return {
                'summary': f'⚠️ AI error: {error_msg[:80]}...',
                'threats': [],
                'insights': []
            }
        
        return {
            'summary': 'Analysis in progress...',
            'threats': [],
            'insights': []
        }
    
    def should_analyze(self):
        """Check if it's time to run analysis"""
        if self.last_analysis_time is None:
            return True
        return (datetime.now() - self.last_analysis_time).seconds >= self.analysis_interval

_rdns_cache = {}
_rdns_pending = set()
_rdns_pool = None


def _rdns_worker(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
    except Exception:
        name = None
    _rdns_cache[ip] = name
    _rdns_pending.discard(ip)
    if name:
        with monitor_data['lock']:
            dev = monitor_data['devices'].get(ip)
            if dev and str(dev.get('name', '')).startswith('Unknown'):
                dev['name'] = name


def reverse_dns(ip):
    """Non-blocking cached reverse lookup: resolves in the background so capture never waits on DNS"""
    global _rdns_pool
    if ip in _rdns_cache:
        if _rdns_cache[ip] is None:
            raise socket.herror(ip)
        return _rdns_cache[ip]
    if ip not in _rdns_pending and len(_rdns_pending) < 256:
        if _rdns_pool is None:
            from concurrent.futures import ThreadPoolExecutor
            _rdns_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='rdns')
        if len(_rdns_cache) > 20000:
            _rdns_cache.clear()
        _rdns_pending.add(ip)
        _rdns_pool.submit(_rdns_worker, ip)
    raise socket.herror(ip)


# Initialize AI analyzer
ai_analyzer = AIAnalyzer()

class ServiceMapper:
    """Maps domains and ports to human-readable services - Comprehensive SOC-level detection"""
    
    SERVICES = {
        # ==================== SOCIAL MEDIA ====================
        'facebook.com': {'name': 'Facebook', 'cat': 'Social', 'action': 'browsing feed'},
        'fbcdn.net': {'name': 'Facebook', 'cat': 'Social', 'action': 'loading media'},
        'fb.com': {'name': 'Facebook', 'cat': 'Social', 'action': 'using app'},
        'instagram.com': {'name': 'Instagram', 'cat': 'Social', 'action': 'browsing feed'},
        'cdninstagram.com': {'name': 'Instagram', 'cat': 'Social', 'action': 'loading media'},
        'twitter.com': {'name': 'Twitter/X', 'cat': 'Social', 'action': 'browsing timeline'},
        'twimg.com': {'name': 'Twitter/X', 'cat': 'Social', 'action': 'loading media'},
        'x.com': {'name': 'X (Twitter)', 'cat': 'Social', 'action': 'browsing timeline'},
        'tiktok.com': {'name': 'TikTok', 'cat': 'Social', 'action': 'watching videos'},
        'tiktokcdn.com': {'name': 'TikTok', 'cat': 'Social', 'action': 'streaming video'},
        'linkedin.com': {'name': 'LinkedIn', 'cat': 'Social', 'action': 'networking'},
        'licdn.com': {'name': 'LinkedIn', 'cat': 'Social', 'action': 'loading content'},
        'snapchat.com': {'name': 'Snapchat', 'cat': 'Social', 'action': 'sending snaps'},
        'sc-cdn.net': {'name': 'Snapchat', 'cat': 'Social', 'action': 'loading media'},
        'reddit.com': {'name': 'Reddit', 'cat': 'Social', 'action': 'browsing subreddits'},
        'redd.it': {'name': 'Reddit', 'cat': 'Social', 'action': 'loading media'},
        'pinterest.com': {'name': 'Pinterest', 'cat': 'Social', 'action': 'browsing pins'},
        'pinimg.com': {'name': 'Pinterest', 'cat': 'Social', 'action': 'loading images'},
        'tumblr.com': {'name': 'Tumblr', 'cat': 'Social', 'action': 'browsing blogs'},
        'quora.com': {'name': 'Quora', 'cat': 'Social', 'action': 'reading answers'},
        'threads.net': {'name': 'Threads', 'cat': 'Social', 'action': 'browsing feed'},
        
        # ==================== MESSAGING ====================
        'whatsapp.com': {'name': 'WhatsApp', 'cat': 'Messaging', 'action': 'sending messages'},
        'whatsapp.net': {'name': 'WhatsApp', 'cat': 'Messaging', 'action': 'messaging'},
        'wa.me': {'name': 'WhatsApp', 'cat': 'Messaging', 'action': 'opening chat'},
        'discord.com': {'name': 'Discord', 'cat': 'Messaging', 'action': 'chatting'},
        'discord.gg': {'name': 'Discord', 'cat': 'Messaging', 'action': 'joining server'},
        'discordapp.com': {'name': 'Discord', 'cat': 'Messaging', 'action': 'using app'},
        'telegram.org': {'name': 'Telegram', 'cat': 'Messaging', 'action': 'sending messages'},
        't.me': {'name': 'Telegram', 'cat': 'Messaging', 'action': 'opening chat'},
        'signal.org': {'name': 'Signal', 'cat': 'Messaging', 'action': 'secure messaging'},
        'skype.com': {'name': 'Skype', 'cat': 'Messaging', 'action': 'video calling'},
        'slack.com': {'name': 'Slack', 'cat': 'Messaging', 'action': 'team messaging'},
        'slack-edge.com': {'name': 'Slack', 'cat': 'Messaging', 'action': 'loading content'},
        'teams.microsoft.com': {'name': 'Microsoft Teams', 'cat': 'Messaging', 'action': 'in meeting'},
        'zoom.us': {'name': 'Zoom', 'cat': 'Messaging', 'action': 'in video meeting'},
        'webex.com': {'name': 'Webex', 'cat': 'Messaging', 'action': 'in video conference'},
        'messenger.com': {'name': 'Messenger', 'cat': 'Messaging', 'action': 'chatting'},
        'viber.com': {'name': 'Viber', 'cat': 'Messaging', 'action': 'messaging'},
        'line.me': {'name': 'LINE', 'cat': 'Messaging', 'action': 'messaging'},
        'wechat.com': {'name': 'WeChat', 'cat': 'Messaging', 'action': 'messaging'},
        
        # ==================== STREAMING / VIDEO ====================
        'youtube.com': {'name': 'YouTube', 'cat': 'Streaming', 'action': 'watching video'},
        'youtu.be': {'name': 'YouTube', 'cat': 'Streaming', 'action': 'watching video'},
        'googlevideo.com': {'name': 'YouTube', 'cat': 'Streaming', 'action': 'streaming video'},
        'ytimg.com': {'name': 'YouTube', 'cat': 'Streaming', 'action': 'loading thumbnails'},
        'netflix.com': {'name': 'Netflix', 'cat': 'Streaming', 'action': 'watching movie/show'},
        'nflxvideo.net': {'name': 'Netflix', 'cat': 'Streaming', 'action': 'streaming video'},
        'nflxso.net': {'name': 'Netflix', 'cat': 'Streaming', 'action': 'streaming'},
        'nflximg.net': {'name': 'Netflix', 'cat': 'Streaming', 'action': 'loading images'},
        'twitch.tv': {'name': 'Twitch', 'cat': 'Streaming', 'action': 'watching stream'},
        'ttvnw.net': {'name': 'Twitch', 'cat': 'Streaming', 'action': 'streaming video'},
        'jtvnw.net': {'name': 'Twitch', 'cat': 'Streaming', 'action': 'loading content'},
        'spotify.com': {'name': 'Spotify', 'cat': 'Streaming', 'action': 'listening to music'},
        'scdn.co': {'name': 'Spotify', 'cat': 'Streaming', 'action': 'streaming audio'},
        'hulu.com': {'name': 'Hulu', 'cat': 'Streaming', 'action': 'watching show'},
        'disneyplus.com': {'name': 'Disney+', 'cat': 'Streaming', 'action': 'watching movie/show'},
        'disney.com': {'name': 'Disney+', 'cat': 'Streaming', 'action': 'browsing'},
        'bamgrid.com': {'name': 'Disney+', 'cat': 'Streaming', 'action': 'streaming'},
        'hbomax.com': {'name': 'HBO Max', 'cat': 'Streaming', 'action': 'watching content'},
        'max.com': {'name': 'Max', 'cat': 'Streaming', 'action': 'watching content'},
        'primevideo.com': {'name': 'Prime Video', 'cat': 'Streaming', 'action': 'watching movie/show'},
        'aiv-cdn.net': {'name': 'Prime Video', 'cat': 'Streaming', 'action': 'streaming'},
        'crunchyroll.com': {'name': 'Crunchyroll', 'cat': 'Streaming', 'action': 'watching anime'},
        'vimeo.com': {'name': 'Vimeo', 'cat': 'Streaming', 'action': 'watching video'},
        'dailymotion.com': {'name': 'Dailymotion', 'cat': 'Streaming', 'action': 'watching video'},
        'soundcloud.com': {'name': 'SoundCloud', 'cat': 'Streaming', 'action': 'listening to music'},
        'deezer.com': {'name': 'Deezer', 'cat': 'Streaming', 'action': 'listening to music'},
        'tidal.com': {'name': 'Tidal', 'cat': 'Streaming', 'action': 'listening to music'},
        'pandora.com': {'name': 'Pandora', 'cat': 'Streaming', 'action': 'listening to radio'},
        'music.apple.com': {'name': 'Apple Music', 'cat': 'Streaming', 'action': 'listening to music'},
        'plex.tv': {'name': 'Plex', 'cat': 'Streaming', 'action': 'streaming media'},
        
        # ==================== GAMING ====================
        'steampowered.com': {'name': 'Steam', 'cat': 'Gaming', 'action': 'playing game'},
        'steamcommunity.com': {'name': 'Steam', 'cat': 'Gaming', 'action': 'community browsing'},
        'steamstatic.com': {'name': 'Steam', 'cat': 'Gaming', 'action': 'loading content'},
        'roblox.com': {'name': 'Roblox', 'cat': 'Gaming', 'action': 'playing game'},
        'rbxcdn.com': {'name': 'Roblox', 'cat': 'Gaming', 'action': 'loading assets'},
        'epicgames.com': {'name': 'Epic Games', 'cat': 'Gaming', 'action': 'playing game'},
        'fortnite.com': {'name': 'Fortnite', 'cat': 'Gaming', 'action': 'playing Fortnite'},
        'playstation.com': {'name': 'PlayStation', 'cat': 'Gaming', 'action': 'online gaming'},
        'playstation.net': {'name': 'PlayStation', 'cat': 'Gaming', 'action': 'online gaming'},
        'xbox.com': {'name': 'Xbox', 'cat': 'Gaming', 'action': 'Xbox Live'},
        'xboxlive.com': {'name': 'Xbox Live', 'cat': 'Gaming', 'action': 'online gaming'},
        'nintendo.com': {'name': 'Nintendo', 'cat': 'Gaming', 'action': 'Nintendo Online'},
        'ea.com': {'name': 'EA Games', 'cat': 'Gaming', 'action': 'playing EA game'},
        'origin.com': {'name': 'EA Origin', 'cat': 'Gaming', 'action': 'using launcher'},
        'ubisoft.com': {'name': 'Ubisoft', 'cat': 'Gaming', 'action': 'playing game'},
        'blizzard.com': {'name': 'Blizzard', 'cat': 'Gaming', 'action': 'playing game'},
        'battle.net': {'name': 'Battle.net', 'cat': 'Gaming', 'action': 'online gaming'},
        'riotgames.com': {'name': 'Riot Games', 'cat': 'Gaming', 'action': 'playing game'},
        'leagueoflegends.com': {'name': 'League of Legends', 'cat': 'Gaming', 'action': 'playing LoL'},
        'valorant.com': {'name': 'Valorant', 'cat': 'Gaming', 'action': 'playing Valorant'},
        'minecraft.net': {'name': 'Minecraft', 'cat': 'Gaming', 'action': 'playing Minecraft'},
        'mojang.com': {'name': 'Minecraft', 'cat': 'Gaming', 'action': 'Minecraft services'},
        
        # ==================== EMAIL ====================
        'gmail.com': {'name': 'Gmail', 'cat': 'Email', 'action': 'checking email'},
        'mail.google.com': {'name': 'Gmail', 'cat': 'Email', 'action': 'reading email'},
        'outlook.com': {'name': 'Outlook', 'cat': 'Email', 'action': 'checking email'},
        'outlook.live.com': {'name': 'Outlook', 'cat': 'Email', 'action': 'reading email'},
        'outlook.office.com': {'name': 'Outlook', 'cat': 'Email', 'action': 'work email'},
        'mail.yahoo.com': {'name': 'Yahoo Mail', 'cat': 'Email', 'action': 'checking email'},
        'protonmail.com': {'name': 'ProtonMail', 'cat': 'Email', 'action': 'secure email'},
        'proton.me': {'name': 'Proton Mail', 'cat': 'Email', 'action': 'secure email'},
        
        # ==================== SHOPPING ====================
        'amazon.com': {'name': 'Amazon', 'cat': 'Shopping', 'action': 'shopping'},
        'amazon.de': {'name': 'Amazon DE', 'cat': 'Shopping', 'action': 'shopping'},
        'amazon.co.uk': {'name': 'Amazon UK', 'cat': 'Shopping', 'action': 'shopping'},
        'ebay.com': {'name': 'eBay', 'cat': 'Shopping', 'action': 'shopping'},
        'ebay.de': {'name': 'eBay DE', 'cat': 'Shopping', 'action': 'shopping'},
        'etsy.com': {'name': 'Etsy', 'cat': 'Shopping', 'action': 'shopping handmade'},
        'aliexpress.com': {'name': 'AliExpress', 'cat': 'Shopping', 'action': 'shopping'},
        'walmart.com': {'name': 'Walmart', 'cat': 'Shopping', 'action': 'shopping'},
        'bestbuy.com': {'name': 'Best Buy', 'cat': 'Shopping', 'action': 'shopping electronics'},
        'shein.com': {'name': 'SHEIN', 'cat': 'Shopping', 'action': 'fashion shopping'},
        'temu.com': {'name': 'Temu', 'cat': 'Shopping', 'action': 'shopping'},
        'zalando.com': {'name': 'Zalando', 'cat': 'Shopping', 'action': 'fashion shopping'},
        
        # ==================== FINANCE / BANKING ====================
        'paypal.com': {'name': 'PayPal', 'cat': 'Finance', 'action': 'making payment'},
        'stripe.com': {'name': 'Stripe', 'cat': 'Finance', 'action': 'processing payment'},
        'venmo.com': {'name': 'Venmo', 'cat': 'Finance', 'action': 'sending money'},
        'wise.com': {'name': 'Wise', 'cat': 'Finance', 'action': 'money transfer'},
        'revolut.com': {'name': 'Revolut', 'cat': 'Finance', 'action': 'banking'},
        'coinbase.com': {'name': 'Coinbase', 'cat': 'Crypto', 'action': 'crypto trading'},
        'binance.com': {'name': 'Binance', 'cat': 'Crypto', 'action': 'crypto trading'},
        'robinhood.com': {'name': 'Robinhood', 'cat': 'Finance', 'action': 'stock trading'},
        
        # ==================== NEWS / MEDIA ====================
        'cnn.com': {'name': 'CNN', 'cat': 'News', 'action': 'reading news'},
        'bbc.com': {'name': 'BBC', 'cat': 'News', 'action': 'reading news'},
        'bbc.co.uk': {'name': 'BBC', 'cat': 'News', 'action': 'reading news'},
        'nytimes.com': {'name': 'NY Times', 'cat': 'News', 'action': 'reading news'},
        'theguardian.com': {'name': 'The Guardian', 'cat': 'News', 'action': 'reading news'},
        'reuters.com': {'name': 'Reuters', 'cat': 'News', 'action': 'reading news'},
        'foxnews.com': {'name': 'Fox News', 'cat': 'News', 'action': 'reading news'},
        'medium.com': {'name': 'Medium', 'cat': 'News', 'action': 'reading articles'},
        'substack.com': {'name': 'Substack', 'cat': 'News', 'action': 'reading newsletter'},
        
        # ==================== TECH / CLOUD ====================
        'google.com': {'name': 'Google', 'cat': 'Tech', 'action': 'searching'},
        'googleapis.com': {'name': 'Google APIs', 'cat': 'Tech', 'action': 'API calls'},
        'gstatic.com': {'name': 'Google', 'cat': 'Tech', 'action': 'loading content'},
        'drive.google.com': {'name': 'Google Drive', 'cat': 'Cloud', 'action': 'accessing files'},
        'docs.google.com': {'name': 'Google Docs', 'cat': 'Productivity', 'action': 'editing document'},
        'sheets.google.com': {'name': 'Google Sheets', 'cat': 'Productivity', 'action': 'editing spreadsheet'},
        'meet.google.com': {'name': 'Google Meet', 'cat': 'Messaging', 'action': 'in video meeting'},
        'calendar.google.com': {'name': 'Google Calendar', 'cat': 'Productivity', 'action': 'checking calendar'},
        'photos.google.com': {'name': 'Google Photos', 'cat': 'Cloud', 'action': 'viewing photos'},
        'maps.google.com': {'name': 'Google Maps', 'cat': 'Navigation', 'action': 'getting directions'},
        'translate.google.com': {'name': 'Google Translate', 'cat': 'Tech', 'action': 'translating'},
        'apple.com': {'name': 'Apple', 'cat': 'Tech', 'action': 'Apple services'},
        'icloud.com': {'name': 'iCloud', 'cat': 'Cloud', 'action': 'syncing data'},
        'mzstatic.com': {'name': 'Apple', 'cat': 'Tech', 'action': 'loading content'},
        'microsoft.com': {'name': 'Microsoft', 'cat': 'Tech', 'action': 'Microsoft services'},
        'office.com': {'name': 'Microsoft 365', 'cat': 'Productivity', 'action': 'using Office'},
        'onedrive.com': {'name': 'OneDrive', 'cat': 'Cloud', 'action': 'syncing files'},
        'sharepoint.com': {'name': 'SharePoint', 'cat': 'Productivity', 'action': 'accessing documents'},
        'windowsupdate.com': {'name': 'Windows Update', 'cat': 'System', 'action': 'downloading updates'},
        'dropbox.com': {'name': 'Dropbox', 'cat': 'Cloud', 'action': 'syncing files'},
        
        # ==================== DEVELOPMENT ====================
        'github.com': {'name': 'GitHub', 'cat': 'Dev', 'action': 'coding'},
        'githubusercontent.com': {'name': 'GitHub', 'cat': 'Dev', 'action': 'loading content'},
        'gitlab.com': {'name': 'GitLab', 'cat': 'Dev', 'action': 'coding'},
        'bitbucket.org': {'name': 'Bitbucket', 'cat': 'Dev', 'action': 'coding'},
        'stackoverflow.com': {'name': 'Stack Overflow', 'cat': 'Dev', 'action': 'searching solutions'},
        'npmjs.com': {'name': 'npm', 'cat': 'Dev', 'action': 'package management'},
        'pypi.org': {'name': 'PyPI', 'cat': 'Dev', 'action': 'Python packages'},
        'docker.com': {'name': 'Docker', 'cat': 'Dev', 'action': 'container management'},
        'docker.io': {'name': 'Docker Hub', 'cat': 'Dev', 'action': 'pulling images'},
        'aws.amazon.com': {'name': 'AWS', 'cat': 'Cloud', 'action': 'cloud services'},
        'amazonaws.com': {'name': 'AWS', 'cat': 'Cloud', 'action': 'cloud services'},
        'azure.com': {'name': 'Azure', 'cat': 'Cloud', 'action': 'cloud services'},
        'cloudflare.com': {'name': 'Cloudflare', 'cat': 'Infrastructure', 'action': 'CDN/security'},
        'vercel.com': {'name': 'Vercel', 'cat': 'Dev', 'action': 'deployment'},
        'netlify.com': {'name': 'Netlify', 'cat': 'Dev', 'action': 'deployment'},
        
        # ==================== AI / ML ====================
        'openai.com': {'name': 'OpenAI', 'cat': 'AI', 'action': 'using ChatGPT'},
        'chat.openai.com': {'name': 'ChatGPT', 'cat': 'AI', 'action': 'chatting with AI'},
        'anthropic.com': {'name': 'Anthropic', 'cat': 'AI', 'action': 'using Claude'},
        'claude.ai': {'name': 'Claude', 'cat': 'AI', 'action': 'chatting with AI'},
        'gemini.google.com': {'name': 'Google Gemini', 'cat': 'AI', 'action': 'chatting with AI'},
        'midjourney.com': {'name': 'Midjourney', 'cat': 'AI', 'action': 'generating images'},
        'huggingface.co': {'name': 'Hugging Face', 'cat': 'AI', 'action': 'ML models'},
        'perplexity.ai': {'name': 'Perplexity', 'cat': 'AI', 'action': 'AI search'},
        'copilot.microsoft.com': {'name': 'Copilot', 'cat': 'AI', 'action': 'AI assistant'},
        
        # ==================== EDUCATION ====================
        'coursera.org': {'name': 'Coursera', 'cat': 'Education', 'action': 'taking course'},
        'udemy.com': {'name': 'Udemy', 'cat': 'Education', 'action': 'taking course'},
        'khanacademy.org': {'name': 'Khan Academy', 'cat': 'Education', 'action': 'learning'},
        'duolingo.com': {'name': 'Duolingo', 'cat': 'Education', 'action': 'learning language'},
        'codecademy.com': {'name': 'Codecademy', 'cat': 'Education', 'action': 'learning to code'},
        'leetcode.com': {'name': 'LeetCode', 'cat': 'Education', 'action': 'coding practice'},
        'wikipedia.org': {'name': 'Wikipedia', 'cat': 'Education', 'action': 'reading article'},
        
        # ==================== ADULT CONTENT ====================
        'pornhub.com': {'name': 'Adult Content', 'cat': 'Adult', 'action': 'viewing adult content'},
        'xvideos.com': {'name': 'Adult Content', 'cat': 'Adult', 'action': 'viewing adult content'},
        'xnxx.com': {'name': 'Adult Content', 'cat': 'Adult', 'action': 'viewing adult content'},
        'onlyfans.com': {'name': 'OnlyFans', 'cat': 'Adult', 'action': 'viewing content'},
        
        # ==================== VPN / PRIVACY ====================
        'nordvpn.com': {'name': 'NordVPN', 'cat': 'VPN', 'action': 'VPN connection'},
        'expressvpn.com': {'name': 'ExpressVPN', 'cat': 'VPN', 'action': 'VPN connection'},
        'surfshark.com': {'name': 'Surfshark', 'cat': 'VPN', 'action': 'VPN connection'},
        'mullvad.net': {'name': 'Mullvad VPN', 'cat': 'VPN', 'action': 'VPN connection'},
        'torproject.org': {'name': 'Tor', 'cat': 'Privacy', 'action': 'anonymous browsing'},
        
        # ==================== FOOD / DELIVERY ====================
        'doordash.com': {'name': 'DoorDash', 'cat': 'Food', 'action': 'ordering food'},
        'ubereats.com': {'name': 'Uber Eats', 'cat': 'Food', 'action': 'ordering food'},
        'grubhub.com': {'name': 'Grubhub', 'cat': 'Food', 'action': 'ordering food'},
        'instacart.com': {'name': 'Instacart', 'cat': 'Food', 'action': 'grocery shopping'},
        'deliveroo.com': {'name': 'Deliveroo', 'cat': 'Food', 'action': 'ordering food'},
        'lieferando.de': {'name': 'Lieferando', 'cat': 'Food', 'action': 'ordering food'},
        
        # ==================== TRAVEL ====================
        'booking.com': {'name': 'Booking.com', 'cat': 'Travel', 'action': 'booking hotel'},
        'airbnb.com': {'name': 'Airbnb', 'cat': 'Travel', 'action': 'booking accommodation'},
        'expedia.com': {'name': 'Expedia', 'cat': 'Travel', 'action': 'booking travel'},
        'uber.com': {'name': 'Uber', 'cat': 'Travel', 'action': 'booking ride'},
        'lyft.com': {'name': 'Lyft', 'cat': 'Travel', 'action': 'booking ride'},
        'maps.apple.com': {'name': 'Apple Maps', 'cat': 'Navigation', 'action': 'getting directions'},
        'waze.com': {'name': 'Waze', 'cat': 'Navigation', 'action': 'navigating'},
        
        # ==================== DATING ====================
        'tinder.com': {'name': 'Tinder', 'cat': 'Dating', 'action': 'swiping'},
        'bumble.com': {'name': 'Bumble', 'cat': 'Dating', 'action': 'dating app'},
        'hinge.co': {'name': 'Hinge', 'cat': 'Dating', 'action': 'dating app'},
        'grindr.com': {'name': 'Grindr', 'cat': 'Dating', 'action': 'dating app'},
        
        # ==================== HEALTH / FITNESS ====================
        'fitbit.com': {'name': 'Fitbit', 'cat': 'Health', 'action': 'syncing fitness data'},
        'strava.com': {'name': 'Strava', 'cat': 'Health', 'action': 'tracking workout'},
        'myfitnesspal.com': {'name': 'MyFitnessPal', 'cat': 'Health', 'action': 'tracking calories'},
        'headspace.com': {'name': 'Headspace', 'cat': 'Health', 'action': 'meditating'},
        'calm.com': {'name': 'Calm', 'cat': 'Health', 'action': 'meditating'},
        
        # ==================== IOT / SMART HOME ====================
        'nest.com': {'name': 'Google Nest', 'cat': 'IoT', 'action': 'smart home control'},
        'ring.com': {'name': 'Ring', 'cat': 'IoT', 'action': 'doorbell/camera'},
        'philips-hue.com': {'name': 'Philips Hue', 'cat': 'IoT', 'action': 'smart lights'},
        'smartthings.com': {'name': 'SmartThings', 'cat': 'IoT', 'action': 'smart home'},
        'alexa.amazon.com': {'name': 'Amazon Alexa', 'cat': 'IoT', 'action': 'voice assistant'},
        
        # ==================== CDN / INFRASTRUCTURE ====================
        'akamai.net': {'name': 'Akamai CDN', 'cat': 'Infrastructure', 'action': 'content delivery'},
        'akamaized.net': {'name': 'Akamai CDN', 'cat': 'Infrastructure', 'action': 'content delivery'},
        'cloudfront.net': {'name': 'CloudFront', 'cat': 'Infrastructure', 'action': 'content delivery'},
        'fastly.net': {'name': 'Fastly CDN', 'cat': 'Infrastructure', 'action': 'content delivery'},
    }
    
    # Port-based service detection for non-SNI traffic
    PORT_SERVICES = {
        20: {'name': 'FTP Data', 'cat': 'FileTransfer', 'action': 'transferring files'},
        21: {'name': 'FTP', 'cat': 'FileTransfer', 'action': 'FTP connection'},
        22: {'name': 'SSH', 'cat': 'Remote', 'action': 'SSH session'},
        23: {'name': 'Telnet', 'cat': 'Remote', 'action': 'Telnet session'},
        25: {'name': 'SMTP', 'cat': 'Email', 'action': 'sending email'},
        53: {'name': 'DNS', 'cat': 'System', 'action': 'DNS lookup'},
        67: {'name': 'DHCP', 'cat': 'System', 'action': 'getting IP address'},
        68: {'name': 'DHCP', 'cat': 'System', 'action': 'DHCP response'},
        80: {'name': 'HTTP', 'cat': 'Web', 'action': 'browsing web'},
        110: {'name': 'POP3', 'cat': 'Email', 'action': 'receiving email'},
        123: {'name': 'NTP', 'cat': 'System', 'action': 'time sync'},
        143: {'name': 'IMAP', 'cat': 'Email', 'action': 'checking email'},
        443: {'name': 'HTTPS', 'cat': 'Web', 'action': 'secure browsing'},
        445: {'name': 'SMB', 'cat': 'FileShare', 'action': 'file sharing'},
        465: {'name': 'SMTPS', 'cat': 'Email', 'action': 'sending secure email'},
        587: {'name': 'SMTP', 'cat': 'Email', 'action': 'sending email'},
        993: {'name': 'IMAPS', 'cat': 'Email', 'action': 'checking secure email'},
        995: {'name': 'POP3S', 'cat': 'Email', 'action': 'receiving secure email'},
        1194: {'name': 'OpenVPN', 'cat': 'VPN', 'action': 'VPN tunnel'},
        1433: {'name': 'MSSQL', 'cat': 'Database', 'action': 'database query'},
        1723: {'name': 'PPTP VPN', 'cat': 'VPN', 'action': 'VPN connection'},
        3306: {'name': 'MySQL', 'cat': 'Database', 'action': 'database query'},
        3389: {'name': 'RDP', 'cat': 'Remote', 'action': 'remote desktop'},
        5060: {'name': 'SIP', 'cat': 'VoIP', 'action': 'VoIP call'},
        5061: {'name': 'SIP-TLS', 'cat': 'VoIP', 'action': 'secure VoIP call'},
        5222: {'name': 'XMPP', 'cat': 'Messaging', 'action': 'instant messaging'},
        5432: {'name': 'PostgreSQL', 'cat': 'Database', 'action': 'database query'},
        5900: {'name': 'VNC', 'cat': 'Remote', 'action': 'remote desktop'},
        6379: {'name': 'Redis', 'cat': 'Database', 'action': 'cache query'},
        8080: {'name': 'HTTP-Alt', 'cat': 'Web', 'action': 'web proxy'},
        8443: {'name': 'HTTPS-Alt', 'cat': 'Web', 'action': 'secure web'},
        9000: {'name': 'Custom App', 'cat': 'App', 'action': 'application'},
        27017: {'name': 'MongoDB', 'cat': 'Database', 'action': 'database query'},
    }

    @staticmethod
    def identify(domain, port=None):
        """Identify service from domain or port"""
        if domain:
            domain = domain.lower()
            # Direct match
            for key, info in ServiceMapper.SERVICES.items():
                if key in domain:
                    return info
        
        # Port-based fallback
        if port and port in ServiceMapper.PORT_SERVICES:
            return ServiceMapper.PORT_SERVICES[port]
            
        return None
    
    @staticmethod
    def identify_by_port(port):
        """Identify service by port number only"""
        return ServiceMapper.PORT_SERVICES.get(port)


class ActivityAnalyzer:
    """Generates human-readable activity descriptions for SOC-like monitoring"""
    
    # Category icons for visual display
    CATEGORY_ICONS = {
        'Social': '👥', 'Messaging': '💬', 'Streaming': '📺', 'Gaming': '🎮',
        'Email': '📧', 'Shopping': '🛒', 'Finance': '💳', 'Crypto': '₿',
        'News': '📰', 'Tech': '🔧', 'Cloud': '☁️', 'Dev': '💻',
        'AI': '🤖', 'Education': '📚', 'Adult': '🔞', 'VPN': '🔒',
        'Food': '🍔', 'Travel': '✈️', 'Dating': '❤️', 'Health': '💪',
        'IoT': '🏠', 'Navigation': '🗺️', 'Productivity': '📊',
        'Remote': '🖥️', 'FileTransfer': '📁', 'FileShare': '📂',
        'Database': '🗄️', 'VoIP': '📞', 'System': '⚙️', 'Web': '🌐',
        'Infrastructure': '🌍', 'Privacy': '🕵️', 'Banking': '🏦'
    }
    
    # Activity verb mappings based on packet characteristics
    ACTIVITY_VERBS = {
        'high_bandwidth': ['streaming', 'downloading', 'uploading'],
        'frequent_small': ['chatting', 'messaging', 'browsing'],
        'video_call': ['in video call', 'screen sharing'],
        'gaming': ['playing online', 'in multiplayer session'],
    }
    
    @staticmethod
    def get_icon(category):
        """Get emoji icon for category"""
        return ActivityAnalyzer.CATEGORY_ICONS.get(category, '📱')
    
    @staticmethod
    def generate_activity_description(service_info, packet_info, context=None):
        """Generate a human-readable activity description"""
        if not service_info:
            return None
        
        service_name = service_info.get('name', 'Unknown')
        category = service_info.get('cat', 'Unknown')
        default_action = service_info.get('action', 'using')
        icon = ActivityAnalyzer.get_icon(category)
        
        # Enhance action based on packet characteristics
        action = default_action
        packet_size = packet_info.get('size', 0)
        port = packet_info.get('details', {}).get('dport', 0)
        
        # Detect video streaming (large packets to streaming services)
        if category == 'Streaming' and packet_size > 1000:
            if 'video' in service_name.lower() or service_name in ['YouTube', 'Netflix', 'Twitch', 'Disney+']:
                action = 'watching video on'
            elif service_name in ['Spotify', 'Apple Music', 'SoundCloud', 'Deezer']:
                action = 'listening to music on'
        
        # Detect video calls
        if category == 'Messaging' and port in [443, 8443]:
            if service_name in ['Zoom', 'Microsoft Teams', 'Google Meet', 'Webex', 'Skype']:
                if packet_size > 500:
                    action = 'in video call on'
                else:
                    action = 'in meeting on'
        
        # Detect file transfers
        if port in [20, 21, 22, 445]:
            action = 'transferring files via'
        
        # Detect email activity
        if port in [25, 465, 587]:
            action = 'sending email via'
        elif port in [110, 143, 993, 995]:
            action = 'checking email on'
        
        return {
            'icon': icon,
            'action': action,
            'service': service_name,
            'category': category,
            'description': f"{icon} {action} {service_name}"
        }
    
    @staticmethod
    def analyze_dns_activity(domain, src_ip):
        """Analyze DNS query to determine activity"""
        service = ServiceMapper.identify(domain)
        if service:
            icon = ActivityAnalyzer.get_icon(service['cat'])
            action = service.get('action', 'accessing')
            return {
                'icon': icon,
                'action': action,
                'service': service['name'],
                'category': service['cat'],
                'domain': domain,
                'description': f"{icon} {action} {service['name']}"
            }
        return None
    
    @staticmethod
    def analyze_port_activity(port, src_ip, dst_ip, packet_size):
        """Analyze activity based on port number"""
        service = ServiceMapper.identify_by_port(port)
        if service:
            icon = ActivityAnalyzer.get_icon(service['cat'])
            action = service.get('action', 'using')
            
            # Enhance based on packet size
            if port in [5060, 5061] and packet_size > 200:
                action = 'on VoIP call'
            elif port == 3389 and packet_size > 1000:
                action = 'remote desktop session (active)'
            elif port == 22:
                action = 'SSH session active'
            
            return {
                'icon': icon,
                'action': action,
                'service': service['name'],
                'category': service['cat'],
                'port': port,
                'description': f"{icon} {action}"
            }
        return None


class ARPScanner:
    def __init__(self, interface=None):
        self.interface = interface
        self.running = False
        
    def scan(self):
        """Perform active ARP scan to identify devices"""
        while self.running:
            try:
                # Get local IP and subnet
                my_ip = AdvancedPacketMonitor.get_my_ip_static()
                if my_ip == "127.0.0.1": 
                    time.sleep(10)
                    continue
                    
                # Assume /24 subnet for simplicity
                subnet = '.'.join(my_ip.split('.')[:3]) + '.0/24'
                
                # Create ARP request
                arp = ARP(pdst=subnet)
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = ether/arp
                
                # Send and receive
                result = srp(packet, timeout=2, verbose=0, iface=self.interface)[0]
                
                timestamp = datetime.now()
                for sent, received in result:
                    ip = received.psrc
                    mac = received.hwsrc
                    
                    with monitor_data['lock']:
                        if ip not in monitor_data['devices']:
                            monitor_data['devices'][ip] = {
                                'ip': ip,
                                'mac': mac,
                                'name': AdvancedPacketMonitor.get_device_name_static(ip, mac),
                                'first_seen': timestamp.isoformat(),
                                'last_seen': timestamp.isoformat(),
                                'packets_sent': 0,
                                'packets_received': 0,
                                'bytes_sent': 0,
                                'bytes_received': 0,
                                'status': 'online',
                                'discovery_method': 'arp_scan'
                            }
                        else:
                            # Update existing device
                            monitor_data['devices'][ip]['status'] = 'online'
                            monitor_data['devices'][ip]['last_seen'] = timestamp.isoformat()
                            if monitor_data['devices'][ip]['mac'] == 'unknown':
                                monitor_data['devices'][ip]['mac'] = mac
            except Exception as e:
                print(f"ARP Scan Error: {e}")
            
            # Wait before next scan
            time.sleep(60)

    def start(self):
        self.running = True
        thread = threading.Thread(target=self.scan, daemon=True)
        thread.start()

    def stop(self):
        self.running = False

class AdvancedPacketMonitor:
    def __init__(self, interface=None):
        self.syn_tracker = defaultdict(dict)
        self.alert_last = {}
        self.arp_table = {}
        self.packet_writer = None
        self.replay = False
        self.interface = interface
        self.packet_count = 0
        self.my_ip = self.get_my_ip()
    
    @staticmethod
    def get_my_ip_static():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    def get_my_ip(self):
        return self.get_my_ip_static()
    
    def format_hex_dump(self, data, bytes_per_line=16):
        """Format data as hex dump"""
        lines = []
        for i in range(0, min(len(data), 512), bytes_per_line):
            chunk = data[i:i+bytes_per_line]
            hex_part = ' '.join(f'{b:02x}' for b in chunk)
            ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            lines.append({
                'offset': f'{i:04x}',
                'hex': hex_part,
                'ascii': ascii_part
            })
        return lines
    
    def extract_printable(self, data):
        """Extract printable text"""
        if isinstance(data, bytes):
            try:
                return data.decode('utf-8', errors='ignore')
            except:
                return ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
        return str(data)
    
    def get_tls_sni(self, payload):
        """Extract SNI (Server Name Indication) from TLS Client Hello"""
        try:
            if len(payload) < 50: return None
            
            # TLS Handshake (0x16), Version (0x0301-0x0303)
            if payload[0] != 0x16 or payload[1] != 0x03:
                return None
            
            # Skip Record Header (5 bytes) + Handshake Header (4 bytes)
            # Handshake type must be Client Hello (0x01)
            if payload[5] != 0x01:
                return None
                
            # Pointer to Session ID Length
            # Skip: Record(5) + Handshake(4) + Version(2) + Random(32)
            ptr = 5 + 4 + 2 + 32
            
            if ptr >= len(payload): return None
            session_id_len = payload[ptr]
            ptr += 1 + session_id_len
            
            if ptr + 2 >= len(payload): return None
            cipher_suites_len = struct.unpack('!H', payload[ptr:ptr+2])[0]
            ptr += 2 + cipher_suites_len
            
            if ptr + 1 >= len(payload): return None
            comp_methods_len = payload[ptr]
            ptr += 1 + comp_methods_len
            
            if ptr + 2 >= len(payload): return None
            extensions_len = struct.unpack('!H', payload[ptr:ptr+2])[0]
            ptr += 2
            
            # Parse extensions
            end = ptr + extensions_len
            while ptr + 4 <= end and ptr + 4 <= len(payload):
                ext_type = struct.unpack('!H', payload[ptr:ptr+2])[0]
                ext_len = struct.unpack('!H', payload[ptr+2:ptr+4])[0]
                ptr += 4
                
                if ext_type == 0: # SNI Extension
                    if ptr + 2 > end: return None
                    list_len = struct.unpack('!H', payload[ptr:ptr+2])[0]
                    ptr += 2
                    if ptr + 3 > end: return None
                    name_type = payload[ptr]
                    name_len = struct.unpack('!H', payload[ptr+1:ptr+3])[0]
                    ptr += 3
                    if name_type == 0 and ptr + name_len <= end:
                        return payload[ptr:ptr+name_len].decode('utf-8')
                else:
                    ptr += ext_len
                    
        except Exception as e:
            pass
        return None
    
    def _alert_once(self, key, now):
        last = self.alert_last.get(key)
        if last is not None and now - last < ALERT_COOLDOWN:
            return False
        self.alert_last[key] = now
        if len(self.alert_last) > 50000:
            self.alert_last.clear()
        return True

    def detect_suspicious_activity(self, packet_info):
        """Detect suspicious patterns (rate-limited so one event does not flood the alert list)"""
        alerts = []
        details = packet_info.get('details', {})
        src, dst = packet_info.get('src_ip'), packet_info.get('dst_ip')
        now = time.time()

        # Port scan: many distinct destination ports from one source to one target in a short window
        if details.get('flags') == 'S' and 'dport' in details:
            ports = self.syn_tracker[(src, dst)]
            ports[details['dport']] = now
            for p, t in list(ports.items()):
                if now - t > SCAN_WINDOW:
                    del ports[p]
            if len(ports) >= SCAN_PORT_THRESHOLD and self._alert_once(('scan', src, dst), now):
                alerts.append({
                    'type': 'Port Scan',
                    'severity': 'high',
                    'message': f"Port scan: {src} sent SYN to {len(ports)} ports on {dst} within {SCAN_WINDOW}s"
                })
            if len(self.syn_tracker) > 10000:
                self.syn_tracker.clear()

        # Cleartext / risky services
        dport = details.get('dport', 0)
        if dport in [23, 21, 445, 139, 135] and self._alert_once(('port', src, dst, dport), now):
            alerts.append({
                'type': 'Unusual Port',
                'severity': 'low',
                'message': f"Connection from {src} to {dst} on uncommon/cleartext port {dport}"
            })

        # ARP spoofing: the same IP announced by a different MAC
        if packet_info.get('protocol') == 'ARP' and details.get('operation') == 'Reply':
            mac = details.get('hwsrc')
            known = self.arp_table.get(src)
            if known and mac and known != mac and self._alert_once(('arp', src, known, mac), now):
                alerts.append({
                    'type': 'ARP Spoofing',
                    'severity': 'high',
                    'message': f"{src} moved from MAC {known} to {mac} (possible ARP spoofing / MITM)"
                })
            if mac:
                self.arp_table[src] = mac

        return alerts

    def get_device_name(self, ip, mac=None):
        """Try to identify device"""
        try:
            hostname = reverse_dns(ip)
            return hostname
        except:
            if mac:
                # Check MAC vendor
                oui = mac[:8].upper().replace(':', '')
                if 'APPLE' in oui or any(x in mac.upper() for x in ['00:03:93', '00:1B:63', '04:0C:CE']):
                    return f"Apple Device ({ip})"
                elif any(x in mac.upper() for x in ['00:15:5D', '00:50:F2']):
                    return f"Microsoft Device ({ip})"
            return f"Unknown ({ip})"

    @staticmethod
    def get_device_name_static(ip, mac=None):
        try:
            return reverse_dns(ip)
        except:
             if mac and mac != 'unknown':
                # Simple vendor check
                oui = mac[:8].upper().replace(':', '')
                vendors = {
                    '00:03:93': 'Apple', '00:1B:63': 'Apple', '04:0C:CE': 'Apple',
                    '00:15:5D': 'Microsoft', '00:50:F2': 'Microsoft',
                    'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi',
                    '00:1A:11': 'Google', 'F4:F5:D8': 'Google'
                }
                for v_oui, vendor in vendors.items():
                    if v_oui.replace(':','') in oui:
                        return f"{vendor} Device"
        return f"Unknown Device"
    
    def analyze_http(self, payload):
        """Analyze HTTP traffic"""
        try:
            text = self.extract_printable(payload)
            
            # HTTP Request
            if text.startswith('GET ') or text.startswith('POST ') or text.startswith('PUT '):
                lines = text.split('\r\n')
                method_line = lines[0].split()
                
                headers = {}
                for line in lines[1:]:
                    if ':' in line:
                        key, value = line.split(':', 1)
                        headers[key.strip()] = value.strip()
                
                return {
                    'type': 'request',
                    'method': method_line[0] if len(method_line) > 0 else 'UNKNOWN',
                    'path': method_line[1] if len(method_line) > 1 else '/',
                    'host': headers.get('Host', 'unknown'),
                    'user_agent': headers.get('User-Agent', 'unknown'),
                    'headers': headers
                }
            
            # HTTP Response
            elif text.startswith('HTTP/'):
                lines = text.split('\r\n')
                status_line = lines[0].split()
                
                headers = {}
                for line in lines[1:]:
                    if ':' in line:
                        key, value = line.split(':', 1)
                        headers[key.strip()] = value.strip()
                
                return {
                    'type': 'response',
                    'status': status_line[1] if len(status_line) > 1 else 'unknown',
                    'content_type': headers.get('Content-Type', 'unknown'),
                    'headers': headers
                }
        except:
            pass
        
        return None
    
    def process_packet(self, packet):
        """Process each packet with detailed analysis"""
        try:
            self.packet_count += 1
            timestamp = datetime.fromtimestamp(float(packet.time)) if self.replay else datetime.now()
            with monitor_data['lock']:
                monitor_data['raw_packets'].append(packet)
            if self.packet_writer is not None:
                self.packet_writer.write(packet)
            
            # Basic packet info
            packet_info = {
                'id': self.packet_count,
                'timestamp': timestamp.strftime('%H:%M:%S.%f')[:-3],
                'full_timestamp': timestamp.isoformat(),
                'size': len(packet),
                'protocol': 'OTHER',
                'details': {},
                'payload': None,
                'hex_dump': None,
                'http_info': None,
                'direction': 'unknown'
            }
            
            # Handle 802.11 Monitor Mode packets (RadioTap header)
            if packet.haslayer(RadioTap):
                packet_info['is_wifi_monitor'] = True
                
                # Get signal strength if available
                try:
                    packet_info['signal_dbm'] = packet[RadioTap].dBm_AntSignal
                except:
                    packet_info['signal_dbm'] = None
                
                if packet.haslayer(Dot11):
                    dot11 = packet[Dot11]
                    packet_info['src_mac'] = dot11.addr2 if dot11.addr2 else 'unknown'
                    packet_info['dst_mac'] = dot11.addr1 if dot11.addr1 else 'unknown'
                    packet_info['bssid'] = dot11.addr3 if dot11.addr3 else 'unknown'
                    
                    # Frame type detection
                    frame_type = dot11.type
                    frame_subtype = dot11.subtype
                    
                    if frame_type == 0:  # Management frames
                        packet_info['protocol'] = 'WIFI_MGMT'
                        if packet.haslayer(Dot11Beacon):
                            packet_info['protocol'] = 'WIFI_BEACON'
                            # Extract SSID
                            try:
                                elt = packet[Dot11Elt]
                                while elt:
                                    if elt.ID == 0:  # SSID
                                        ssid = elt.info.decode('utf-8', errors='ignore')
                                        packet_info['ssid'] = ssid if ssid else '<hidden>'
                                        break
                                    elt = elt.payload.getlayer(Dot11Elt)
                            except:
                                packet_info['ssid'] = '<unknown>'
                        elif packet.haslayer(Dot11ProbeReq):
                            packet_info['protocol'] = 'WIFI_PROBE_REQ'
                            try:
                                elt = packet[Dot11Elt]
                                if elt and elt.ID == 0:
                                    packet_info['probe_ssid'] = elt.info.decode('utf-8', errors='ignore')
                            except:
                                pass
                        elif packet.haslayer(Dot11ProbeResp):
                            packet_info['protocol'] = 'WIFI_PROBE_RESP'
                        elif packet.haslayer(Dot11AssoReq):
                            packet_info['protocol'] = 'WIFI_ASSOC_REQ'
                        elif packet.haslayer(Dot11AssoResp):
                            packet_info['protocol'] = 'WIFI_ASSOC_RESP'
                        elif frame_subtype == 11:
                            packet_info['protocol'] = 'WIFI_AUTH'
                        elif frame_subtype == 12:
                            packet_info['protocol'] = 'WIFI_DEAUTH'
                    elif frame_type == 1:  # Control frames
                        packet_info['protocol'] = 'WIFI_CTRL'
                    elif frame_type == 2:  # Data frames
                        packet_info['protocol'] = 'WIFI_DATA'
                    
                    # Track WiFi devices by MAC
                    with monitor_data['lock']:
                        src_mac = packet_info['src_mac']
                        if src_mac and src_mac != 'unknown' and src_mac != 'ff:ff:ff:ff:ff:ff':
                            mac_key = f"wifi_{src_mac}"
                            if mac_key not in monitor_data['devices']:
                                monitor_data['devices'][mac_key] = {
                                    'ip': 'WiFi Device',
                                    'mac': src_mac,
                                    'name': f"WiFi Device ({src_mac[-8:]})",
                                    'first_seen': timestamp.isoformat(),
                                    'last_seen': timestamp.isoformat(),
                                    'packets_sent': 0,
                                    'packets_received': 0,
                                    'bytes_sent': 0,
                                    'bytes_received': 0,
                                    'ssid': packet_info.get('ssid', ''),
                                    'signal': packet_info.get('signal_dbm'),
                                    'wifi_device': True
                                }
                            else:
                                monitor_data['devices'][mac_key]['last_seen'] = timestamp.isoformat()
                                monitor_data['devices'][mac_key]['packets_sent'] += 1
                                monitor_data['devices'][mac_key]['bytes_sent'] += packet_info['size']
                                if packet_info.get('signal_dbm'):
                                    monitor_data['devices'][mac_key]['signal'] = packet_info['signal_dbm']
                                if packet_info.get('ssid'):
                                    monitor_data['devices'][mac_key]['ssid'] = packet_info['ssid']
                        
                        # Log interesting WiFi events
                        if packet_info['protocol'] in ['WIFI_PROBE_REQ', 'WIFI_AUTH', 'WIFI_DEAUTH', 'WIFI_ASSOC_REQ']:
                            activity_msg = {
                                'WIFI_PROBE_REQ': f"📡 Device {src_mac[-8:]} searching for network: {packet_info.get('probe_ssid', 'any')}",
                                'WIFI_AUTH': f"🔐 Device {src_mac[-8:]} authenticating to network",
                                'WIFI_DEAUTH': f"⚠️ Device {src_mac[-8:]} disconnected/deauth",
                                'WIFI_ASSOC_REQ': f"🔗 Device {src_mac[-8:]} associating to network"
                            }.get(packet_info['protocol'], '')
                            
                            if activity_msg:
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': f"WiFi {src_mac[-8:]}",
                                    'ip': src_mac,
                                    'action': packet_info['protocol'],
                                    'service': 'WiFi',
                                    'category': 'Network',
                                    'icon': '📡',
                                    'source': 'WIFI_MONITOR',
                                    'description': activity_msg
                                })
            
            # Ethernet layer (normal mode)
            elif packet.haslayer(Ether):
                packet_info['src_mac'] = packet[Ether].src
                packet_info['dst_mac'] = packet[Ether].dst
            
            # IP layer (works for both monitor mode data frames and normal mode)
            if packet.haslayer(IP):
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                packet_info['ttl'] = packet[IP].ttl
                packet_info['ip_len'] = packet[IP].len
            elif packet.haslayer(IPv6):
                packet_info['src_ip'] = packet[IPv6].src
                packet_info['dst_ip'] = packet[IPv6].dst
                packet_info['ttl'] = packet[IPv6].hlim
                packet_info['ip_len'] = packet[IPv6].plen
                packet_info['ip_version'] = 6
            else:
                # No IP layer - use MAC addresses as identifiers (monitor mode)
                packet_info['src_ip'] = packet_info.get('src_mac', 'unknown')
                packet_info['dst_ip'] = packet_info.get('dst_mac', 'unknown')
            
            # Determine direction
            if packet_info.get('src_ip') == self.my_ip:
                packet_info['direction'] = 'outgoing'
            elif packet_info.get('dst_ip') == self.my_ip:
                packet_info['direction'] = 'incoming'
            elif packet_info.get('is_wifi_monitor'):
                packet_info['direction'] = 'captured'  # Monitor mode captures all
            else:
                packet_info['direction'] = 'forwarded'
            
            # Update device info (skip for WiFi monitor mode - handled separately above)
            if not packet_info.get('is_wifi_monitor') and packet_info.get('src_ip'):
                with monitor_data['lock']:
                    if packet_info['src_ip'] not in monitor_data['devices']:
                        monitor_data['devices'][packet_info['src_ip']] = {
                            'ip': packet_info['src_ip'],
                            'mac': packet_info.get('src_mac', 'unknown'),
                            'name': self.get_device_name(packet_info['src_ip'], packet_info.get('src_mac')),
                            'first_seen': timestamp.isoformat(),
                            'packets_sent': 0,
                            'packets_received': 0,
                            'bytes_sent': 0,
                            'bytes_received': 0
                        }
                    
                    # Update bandwidth stats
                    if packet_info['direction'] == 'outgoing':
                        monitor_data['devices'][packet_info['src_ip']]['packets_sent'] += 1
                        monitor_data['devices'][packet_info['src_ip']]['bytes_sent'] += packet_info['size']
                        monitor_data['bandwidth'][packet_info['src_ip']]['sent'] += packet_info['size']
                    elif packet_info['direction'] == 'incoming':
                        if packet_info['dst_ip'] in monitor_data['devices']:
                            monitor_data['devices'][packet_info['dst_ip']]['packets_received'] += 1
                            monitor_data['devices'][packet_info['dst_ip']]['bytes_received'] += packet_info['size']
                            monitor_data['bandwidth'][packet_info['dst_ip']]['received'] += packet_info['size']
            
            # TCP
            if packet.haslayer(TCP):
                packet_info['protocol'] = 'TCP'
                packet_info['details'] = {
                    'sport': packet[TCP].sport,
                    'dport': packet[TCP].dport,
                    'flags': str(packet[TCP].flags),
                    'seq': packet[TCP].seq,
                    'ack': packet[TCP].ack,
                    'window': packet[TCP].window
                }
                
                with monitor_data['lock']:
                    monitor_data['stats']['tcp'] += 1
                    monitor_data['ports'][packet[TCP].dport] += 1
                    
                    # Detect HTTPS
                    if packet[TCP].dport == 443 or packet[TCP].sport == 443:
                        monitor_data['stats']['https'] += 1
                        packet_info['protocol'] = 'HTTPS'
                    # Detect HTTP
                    elif packet[TCP].dport == 80 or packet[TCP].sport == 80:
                        monitor_data['stats']['http'] += 1
                        packet_info['protocol'] = 'HTTP'
                    
                    # Port-based Activity Detection for important protocols
                    dport = packet[TCP].dport
                    important_ports = [21, 22, 23, 25, 110, 143, 445, 465, 587, 993, 995, 3389, 5060, 5061, 5900]
                    if dport in important_ports:
                        activity = ActivityAnalyzer.analyze_port_activity(
                            dport, packet_info['src_ip'], packet_info['dst_ip'], packet_info['size']
                        )
                        if activity:
                            session_key = f"{packet_info['src_ip']}:{activity['service']}:{dport}"
                            last_seen = monitor_data['active_sessions'].get(session_key)
                            
                            should_log = True
                            if last_seen:
                                last_time = datetime.fromisoformat(last_seen)
                                if (timestamp - last_time).seconds < 60:
                                    should_log = False
                            
                            if should_log:
                                monitor_data['active_sessions'][session_key] = timestamp.isoformat()
                                device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': device_name,
                                    'ip': packet_info['src_ip'],
                                    'action': activity['action'],
                                    'service': activity['service'],
                                    'category': activity['category'],
                                    'icon': activity['icon'],
                                    'port': dport,
                                    'source': 'PORT',
                                    'description': activity['description']
                                })
                
                # Analyze payload
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    packet_info['payload_size'] = len(payload)
                    packet_info['payload'] = self.extract_printable(payload[:1000])
                    packet_info['hex_dump'] = self.format_hex_dump(payload)
                    
                    # HTTP analysis - capture FULL details
                    if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                        http_info = self.analyze_http(payload)
                        if http_info:
                            packet_info['http_info'] = http_info
                            with monitor_data['lock']:
                                monitor_data['http_requests'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'src_ip': packet_info['src_ip'],
                                    'dst_ip': packet_info['dst_ip'],
                                    'info': http_info
                                })
                                
                                # Log HTTP activity with FULL URL details
                                if http_info.get('type') == 'request':
                                    host = http_info.get('host', packet_info['dst_ip'])
                                    path = http_info.get('path', '/')
                                    method = http_info.get('method', 'GET')
                                    user_agent = http_info.get('user_agent', 'Unknown')
                                    full_url = f"http://{host}{path}"
                                    
                                    # Identify service
                                    service = ServiceMapper.identify(host)
                                    device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                    
                                    # Determine action based on path/method
                                    action = 'browsing'
                                    if method == 'POST':
                                        action = 'submitting form on'
                                    elif '/search' in path or 'q=' in path:
                                        action = 'searching on'
                                    elif '/login' in path or '/auth' in path:
                                        action = 'logging into'
                                    elif '/api/' in path:
                                        action = 'using API on'
                                    elif any(ext in path.lower() for ext in ['.mp4', '.webm', '.m3u8', '.ts']):
                                        action = 'streaming video from'
                                    elif any(ext in path.lower() for ext in ['.mp3', '.wav', '.flac', '.m4a']):
                                        action = 'streaming audio from'
                                    elif any(ext in path.lower() for ext in ['.jpg', '.png', '.gif', '.webp']):
                                        action = 'loading images from'
                                    elif any(ext in path.lower() for ext in ['.pdf', '.doc', '.xls', '.zip']):
                                        action = 'downloading file from'
                                    
                                    monitor_data['activity_stream'].append({
                                        'timestamp': timestamp.isoformat(),
                                        'device': device_name,
                                        'ip': packet_info['src_ip'],
                                        'action': action,
                                        'service': service['name'] if service else host,
                                        'category': service['cat'] if service else 'Web',
                                        'icon': ActivityAnalyzer.get_icon(service['cat']) if service else '🌐',
                                        'domain': host,
                                        'full_url': full_url,
                                        'path': path,
                                        'method': method,
                                        'user_agent': user_agent,
                                        'protocol': 'HTTP',
                                        'dst_ip': packet_info['dst_ip'],
                                        'bytes': packet_info['size'],
                                        'source': 'HTTP'
                                    })
                    
                    # Detect content type
                    if payload.startswith(b'\x17\x03\x03') or payload.startswith(b'\x16\x03'):
                        packet_info['content_type'] = 'TLS/SSL Encrypted'
                        
                        # Try to extract SNI
                        sni = self.get_tls_sni(payload)
                        if sni:
                            packet_info['details']['sni'] = sni
                            
                            # Service Identification
                            service = ServiceMapper.identify(sni)
                            service_name = service['name'] if service else None
                            
                            with monitor_data['lock']:
                                monitor_data['visited_sites'][sni]['count'] += 1
                                monitor_data['visited_sites'][sni]['last_seen'] = timestamp.isoformat()
                                monitor_data['visited_sites'][sni]['ips'].add(packet_info['src_ip'])
                                monitor_data['visited_sites'][sni]['type'] = 'HTTPS'
                                
                                # Activity Stream - Log EVERYTHING with full details
                                session_key = f"{packet_info['src_ip']}:{sni}"
                                last_seen = monitor_data['active_sessions'].get(session_key)
                                
                                should_log = True
                                if last_seen:
                                    last_time = datetime.fromisoformat(last_seen)
                                    if (timestamp - last_time).seconds < 10:  # 10s debounce for more detail
                                        should_log = False
                                
                                if should_log:
                                    monitor_data['active_sessions'][session_key] = timestamp.isoformat()
                                    device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                    
                                    # Get service info or create generic entry
                                    if service:
                                        activity = ActivityAnalyzer.generate_activity_description(service, packet_info)
                                        icon = activity['icon'] if activity else '🌐'
                                        action = activity['action'] if activity else 'accessing'
                                        service_name = service['name']
                                        category = service['cat']
                                    else:
                                        # Unknown service - still log it with full domain
                                        icon = '🌐'
                                        action = 'visiting'
                                        service_name = sni  # Show full domain as service
                                        category = 'Web'
                                    
                                    monitor_data['activity_stream'].append({
                                        'timestamp': timestamp.isoformat(),
                                        'device': device_name,
                                        'ip': packet_info['src_ip'],
                                        'action': action,
                                        'service': service_name,
                                        'category': category,
                                        'icon': icon,
                                        'domain': sni,
                                        'full_url': f"https://{sni}/",
                                        'protocol': 'HTTPS',
                                        'dst_ip': packet_info.get('dst_ip', ''),
                                        'bytes': packet_info['size'],
                                        'source': 'SNI'
                                    })
                                
                    elif payload.startswith(b'GET ') or payload.startswith(b'POST '):
                        packet_info['content_type'] = 'HTTP Request'
                    elif payload.startswith(b'HTTP/'):
                        packet_info['content_type'] = 'HTTP Response'
                    elif b'{' in payload[:10] or b'[' in payload[:10]:
                        packet_info['content_type'] = 'JSON'
                    elif sum(32 <= b < 127 for b in payload) / len(payload) > 0.7:
                        packet_info['content_type'] = 'Text'
                    else:
                        packet_info['content_type'] = 'Binary'
            
            # UDP
            elif packet.haslayer(UDP):
                packet_info['protocol'] = 'UDP'
                dport = packet[UDP].dport
                sport = packet[UDP].sport
                packet_info['details'] = {
                    'sport': sport,
                    'dport': dport,
                    'length': packet[UDP].len
                }
                
                # Detect specific UDP protocols
                if dport == 51820 or sport == 51820:
                    packet_info['protocol'] = 'WireGuard'
                    packet_info['content_type'] = 'WireGuard VPN (Encrypted)'
                    packet_info['details']['service'] = 'WireGuard VPN'
                    packet_info['details']['note'] = 'Traffic is encrypted - cannot decrypt without VPN keys'
                elif dport == 443 or sport == 443:
                    packet_info['protocol'] = 'QUIC'
                    packet_info['content_type'] = 'QUIC/HTTP3 (Encrypted)'
                    packet_info['details']['service'] = 'QUIC (HTTP/3)'
                elif dport == 1194 or sport == 1194:
                    packet_info['protocol'] = 'OpenVPN'
                    packet_info['content_type'] = 'OpenVPN (Encrypted)'
                    packet_info['details']['service'] = 'OpenVPN'
                elif dport in [500, 4500] or sport in [500, 4500]:
                    packet_info['protocol'] = 'IPSec'
                    packet_info['content_type'] = 'IPSec VPN'
                    packet_info['details']['service'] = 'IPSec VPN'
                elif dport in [5060, 5061] or sport in [5060, 5061]:
                    packet_info['protocol'] = 'SIP'
                    packet_info['content_type'] = 'VoIP Signaling'
                    packet_info['details']['service'] = 'SIP VoIP'
                elif dport in range(16384, 32768) or sport in range(16384, 32768):
                    packet_info['protocol'] = 'RTP'
                    packet_info['content_type'] = 'RTP Media Stream'
                    packet_info['details']['service'] = 'Voice/Video Call'
                elif dport == 123 or sport == 123:
                    packet_info['protocol'] = 'NTP'
                    packet_info['content_type'] = 'Time Sync'
                    packet_info['details']['service'] = 'NTP Time'
                elif dport == 1900 or sport == 1900:
                    packet_info['protocol'] = 'SSDP'
                    packet_info['content_type'] = 'UPnP Discovery'
                    packet_info['details']['service'] = 'SSDP/UPnP'
                elif dport == 5353 or sport == 5353:
                    packet_info['protocol'] = 'mDNS'
                    packet_info['content_type'] = 'Multicast DNS'
                    packet_info['details']['service'] = 'mDNS/Bonjour'
                
                with monitor_data['lock']:
                    monitor_data['stats']['udp'] += 1
                    monitor_data['ports'][dport] += 1
                
                # DNS
                if packet.haslayer(DNS):
                    packet_info['protocol'] = 'DNS'
                    dns = packet[DNS]
                    
                    with monitor_data['lock']:
                        monitor_data['stats']['dns'] += 1
                    
                    if dns.qr == 0 and packet.haslayer(DNSQR):  # Query
                        query = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        packet_info['details']['query'] = query
                        packet_info['details']['type'] = 'Query'
                        packet_info['content_type'] = 'DNS Query'
                        
                        with monitor_data['lock']:
                            monitor_data['dns_queries'][packet_info['src_ip']].append({
                                'domain': query,
                                'timestamp': timestamp.isoformat()
                            })
                            del monitor_data['dns_queries'][packet_info['src_ip']][:-MAX_DNS_PER_IP]
                            
                            # Track visited site via DNS
                            monitor_data['visited_sites'][query]['count'] += 1
                            monitor_data['visited_sites'][query]['last_seen'] = timestamp.isoformat()
                            monitor_data['visited_sites'][query]['ips'].add(packet_info['src_ip'])
                            if monitor_data['visited_sites'][query]['type'] == 'unknown':
                                monitor_data['visited_sites'][query]['type'] = 'DNS'
                            
                            # DNS-based Activity Detection - Log ALL DNS queries
                            session_key = f"{packet_info['src_ip']}:DNS:{query}"
                            last_seen = monitor_data['active_sessions'].get(session_key)
                            
                            should_log = True
                            if last_seen:
                                last_time = datetime.fromisoformat(last_seen)
                                if (timestamp - last_time).seconds < 5:  # 5s debounce for DNS
                                    should_log = False
                            
                            if should_log:
                                monitor_data['active_sessions'][session_key] = timestamp.isoformat()
                                device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                
                                # Try to identify service
                                service = ServiceMapper.identify(query)
                                if service:
                                    icon = ActivityAnalyzer.get_icon(service['cat'])
                                    action = service.get('action', 'looking up')
                                    service_name = service['name']
                                    category = service['cat']
                                else:
                                    icon = '🔍'
                                    action = 'looking up'
                                    service_name = query
                                    category = 'DNS'
                                
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': device_name,
                                    'ip': packet_info['src_ip'],
                                    'action': action,
                                    'service': service_name,
                                    'category': category,
                                    'icon': icon,
                                    'domain': query,
                                    'full_url': f"dns://{query}",
                                    'protocol': 'DNS',
                                    'source': 'DNS'
                                })
                    else:  # Response
                        packet_info['details']['type'] = 'Response'
                        packet_info['content_type'] = 'DNS Response'
                        
                        # Extract answers
                        if dns.ancount > 0:
                            answers = []
                            for i in range(min(dns.ancount, 5)):
                                try:
                                    answer = packet[DNSRR][i] if dns.ancount > 1 else packet[DNSRR]
                                    if hasattr(answer, 'rdata'):
                                        answers.append(str(answer.rdata))
                                except:
                                    pass
                            packet_info['details']['answers'] = answers
                
                # Other UDP payload
                elif packet.haslayer(Raw):
                    payload = packet[Raw].load
                    packet_info['payload_size'] = len(payload)
                    packet_info['payload'] = self.extract_printable(payload[:1000])
                    packet_info['hex_dump'] = self.format_hex_dump(payload)
            
            # ICMP
            elif packet.haslayer(ICMP):
                packet_info['protocol'] = 'ICMP'
                packet_info['details'] = {
                    'type': packet[ICMP].type,
                    'code': packet[ICMP].code
                }
                
                with monitor_data['lock']:
                    monitor_data['stats']['icmp'] += 1
                
                # ICMP type names
                icmp_types = {
                    0: 'Echo Reply',
                    3: 'Destination Unreachable',
                    8: 'Echo Request',
                    11: 'Time Exceeded'
                }
                packet_info['details']['type_name'] = icmp_types.get(packet[ICMP].type, 'Unknown')
            
            # ARP
            elif packet.haslayer(ARP):
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
                packet_info['details'] = {
                    'operation': 'Request' if packet[ARP].op == 1 else 'Reply',
                    'hwsrc': packet[ARP].hwsrc,
                    'hwdst': packet[ARP].hwdst
                }
            
            # Update global stats
            with monitor_data['lock']:
                monitor_data['packets'].append(packet_info)
                monitor_data['stats']['total_packets'] += 1
                monitor_data['stats']['total_bytes'] += packet_info['size']
                monitor_data['protocols'][packet_info['protocol']] += 1
                
                # Connection tracking
                if 'src_ip' in packet_info and 'dst_ip' in packet_info:
                    conn_key = f"{packet_info['src_ip']}:{packet_info['dst_ip']}"
                    if conn_key not in monitor_data['connections'] and len(monitor_data['connections']) >= MAX_CONNECTIONS:
                        oldest = min(monitor_data['connections'], key=lambda k: monitor_data['connections'][k]['last_seen'] or '')
                        del monitor_data['connections'][oldest]
                    conn = monitor_data['connections'][conn_key]
                    conn['packets'] += 1
                    conn['bytes'] += packet_info['size']
                    if conn['first_seen'] is None:
                        conn['first_seen'] = timestamp.isoformat()
                    conn['last_seen'] = timestamp.isoformat()
                    conn['protocols'].add(packet_info['protocol'])
                    if 'dport' in packet_info.get('details', {}):
                        conn['ports'].add(packet_info['details']['dport'])
                    if 'flags' in packet_info.get('details', {}):
                        conn['flags'].append(packet_info['details']['flags'])
                        del conn['flags'][:-100]
                
                # Security alerts
                alerts = self.detect_suspicious_activity(packet_info)
                for alert in alerts:
                    alert['timestamp'] = timestamp.isoformat()
                    monitor_data['alerts'].append(alert)
        
        except Exception as e:
            # Silently skip problematic packets to keep capture running
            pass
    
    def start(self):
        """Start monitoring"""
        print(f"[+] Starting advanced packet capture on {self.interface or 'default interface'}...")
        print(f"[+] Local IP: {self.my_ip}")
        try:
            sniff(
                iface=self.interface,
                prn=self.process_packet,
                store=False
            )
        except Exception as e:
            print(f"[!] Error: {e}")

    def replay_file(self, path):
        """Feed a pcap/pcapng file through the live analysis pipeline (dashboard replay mode)"""
        self.replay = True
        print(f"[+] Replaying {path} into the dashboard...")
        try:
            with PcapReader(path) as reader:
                for pkt in reader:
                    self.process_packet(pkt)
            print(f"[+] Replay finished: {self.packet_count} packets")
        except Exception as e:
            print(f"[!] Replay error: {e}")

@app.route('/')
def index():
    """Serve the dashboard"""
    return render_template('advanced_dashboard.html')

@app.route('/api/ai-analysis')
def get_ai_analysis():
    """API endpoint for AI analysis"""
    # Snapshot under the lock, then call the (slow) model without holding it
    snapshot = None
    with monitor_data['lock']:
        if ai_analyzer.should_analyze():
            ai_analyzer.last_analysis_time = datetime.now()
            snapshot = {
                'stats': dict(monitor_data['stats']),
                'devices': dict(monitor_data['devices']),
                'alerts': list(monitor_data['alerts']),
            }
    if snapshot is not None:
        analysis = ai_analyzer.analyze_traffic(snapshot)
        with monitor_data['lock']:
            monitor_data['ai_analysis'] = {
                **analysis,
                'last_update': datetime.now().isoformat()
            }
    with monitor_data['lock']:
        return jsonify(monitor_data['ai_analysis'])

@app.route('/api/packet/<int:packet_id>')
def get_packet_details(packet_id):
    """API endpoint for individual packet details"""
    with monitor_data['lock']:
        for pkt in monitor_data['packets']:
            if pkt['id'] == packet_id:
                return jsonify(pkt)
        return jsonify({'error': 'Packet not found'}), 404

@app.route('/packet/<int:packet_id>')
def packet_detail_page(packet_id):
    """Serve packet detail page"""
    return render_template('packet_detail.html', packet_id=packet_id)

@app.route('/api/full-stats')
def get_full_stats():
    """API endpoint for complete statistics"""
    with monitor_data['lock']:
        # Calculate uptime
        uptime = datetime.now() - monitor_data['stats']['start_time']
        
        # Top talkers by bandwidth
        top_talkers = []
        for ip, device in monitor_data['devices'].items():
            total_bytes = device['bytes_sent'] + device['bytes_received']
            top_talkers.append({
                'ip': ip,
                'name': device['name'],
                'bytes_sent': device['bytes_sent'],
                'bytes_received': device['bytes_received'],
                'total_bytes': total_bytes,
                'packets_sent': device['packets_sent'],
                'packets_received': device['packets_received']
            })
        top_talkers.sort(key=lambda x: x['total_bytes'], reverse=True)
        
        # Top connections
        top_connections = []
        for conn_key, conn in sorted(
            monitor_data['connections'].items(),
            key=lambda x: x[1]['bytes'],
            reverse=True
        )[:20]:
            parts = conn_key.split(':')
            src = parts[0] if len(parts) > 0 else 'unknown'
            dst = parts[1] if len(parts) > 1 else 'unknown'
            top_connections.append({
                'src': src,
                'dst': dst,
                'packets': conn['packets'],
                'bytes': conn['bytes'],
                'protocols': list(conn['protocols']),
                'ports': list(conn['ports'])[:10],
                'duration': conn['last_seen']
            })
        
        # Top ports
        top_ports = [
            {'port': port, 'count': count}
            for port, count in sorted(
                monitor_data['ports'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:20]
        ]
        
        # Protocol distribution
        protocols = [
            {'name': proto, 'count': count}
            for proto, count in monitor_data['protocols'].items()
        ]
        
        # Visited sites list
        visited_list = []
        for site, data in sorted(monitor_data['visited_sites'].items(), key=lambda x: x[1]['last_seen'], reverse=True)[:50]:
            visited_list.append({
                'domain': site,
                'count': data['count'],
                'last_seen': data['last_seen'],
                'device_count': len(data['ips']),
                'type': data['type']
            })
        
        return jsonify({
            'timestamp': datetime.now().isoformat(),
            'packets': list(monitor_data['packets']),
            'devices': list(monitor_data['devices'].values()),
            'top_talkers': top_talkers[:10],
            'top_connections': top_connections,
            'top_ports': top_ports,
            'protocols': protocols,
            'dns_queries': {
                ip: queries[-20:] for ip, queries in monitor_data['dns_queries'].items()
            },
            'http_requests': list(monitor_data['http_requests'])[-20:],
            'alerts': list(monitor_data['alerts']),
            'stats': {
                **monitor_data['stats'],
                'uptime_seconds': uptime.total_seconds(),
                'packets_per_second': monitor_data['stats']['total_packets'] / max(uptime.total_seconds(), 1),
                'bytes_per_second': monitor_data['stats']['total_bytes'] / max(uptime.total_seconds(), 1)
            },
            'visited_sites': visited_list,
            'activity_stream': list(monitor_data['activity_stream'])
        })

@app.route('/api/pcap/analyze', methods=['POST'])
def pcap_analyze():
    """Upload a pcap/pcapng file and get the full raw-text report"""
    f = request.files.get('file')
    if f is None or not f.filename:
        return jsonify({'error': 'no file uploaded (form field "file")'}), 400
    name = os.path.basename(f.filename)
    os.makedirs(PCAP_REPORT_DIR, exist_ok=True)
    rid = uuid.uuid4().hex
    src = os.path.join(PCAP_REPORT_DIR, rid + '.pcap')
    dst = os.path.join(PCAP_REPORT_DIR, rid + '.txt')
    f.save(src)
    try:
        secs = pcap_analyzer.parse_sections(request.form.get('sections') or None, request.form.get('skip') or None)
    except SystemExit as e:
        os.unlink(src)
        return jsonify({'error': str(e)}), 400
    opts = {
        'sections': secs,
        'hex_in_packets': request.form.get('no_hex') not in ('1', 'true', 'on'),
        'display_filter': request.form.get('display_filter') or None,
        'max_packets': int(request.form.get('max_packets') or 0),
    }
    bpf = request.form.get('filter') or None
    try:
        with open(dst, 'w', encoding='utf-8', errors='replace') as out:
            pcap_analyzer.analyze_pcap(src, out, filter_bpf=bpf, display_name=name, **opts)
    except (Exception, SystemExit) as e:
        return jsonify({'error': f'analysis failed: {e}'}), 400
    finally:
        try:
            os.unlink(src)
        except OSError:
            pass
    with pcap_reports_lock:
        pcap_reports[rid] = {'name': name, 'path': dst, 'created': datetime.now().isoformat()}
    size = os.path.getsize(dst)
    limit = int(request.form.get('preview_bytes') or 5 * 1024 * 1024)
    with open(dst, encoding='utf-8', errors='replace') as fh:
        text = fh.read(limit)
    return jsonify({'id': rid, 'name': name, 'size': size, 'truncated': size > len(text.encode('utf-8')),
                    'report': text})


@app.route('/api/pcap/report/<rid>')
def pcap_report(rid):
    """Download a previously generated report as .txt"""
    if not re.fullmatch(r'[0-9a-f]{32}', rid):
        return jsonify({'error': 'bad id'}), 400
    with pcap_reports_lock:
        rep = pcap_reports.get(rid)
    if not rep or not os.path.exists(rep['path']):
        return jsonify({'error': 'report not found'}), 404
    base = os.path.splitext(rep['name'])[0] or 'capture'
    return send_file(rep['path'], mimetype='text/plain', as_attachment=request.args.get('inline') != '1',
                     download_name=f'{base}_report.txt')


@app.route('/api/export.pcap')
def export_pcap():
    """Download the packets captured so far (last MONITOR_KEEP_PACKETS) as a pcap"""
    with monitor_data['lock']:
        pkts = list(monitor_data['raw_packets'])
    os.makedirs(PCAP_REPORT_DIR, exist_ok=True)
    path = os.path.join(PCAP_REPORT_DIR, 'live_export.pcap')
    wrpcap(path, pkts)
    return send_file(path, mimetype='application/vnd.tcpdump.pcap', as_attachment=True,
                     download_name=f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap")


@app.route('/api/export/report')
def export_report():
    """Run the raw-text PCAP analysis on the live capture buffer"""
    with monitor_data['lock']:
        pkts = list(monitor_data['raw_packets'])
    if not pkts:
        return jsonify({'error': 'no packets captured yet'}), 400
    os.makedirs(PCAP_REPORT_DIR, exist_ok=True)
    path = os.path.join(PCAP_REPORT_DIR, 'live_export_report.pcap')
    wrpcap(path, pkts)
    rid = uuid.uuid4().hex
    dst = os.path.join(PCAP_REPORT_DIR, rid + '.txt')
    with open(dst, 'w', encoding='utf-8', errors='replace') as out:
        pcap_analyzer.analyze_pcap(path, out, display_name='live capture')
    with pcap_reports_lock:
        pcap_reports[rid] = {'name': 'live_capture.pcap', 'path': dst, 'created': datetime.now().isoformat()}
    return pcap_report(rid)


def start_monitor(interface=None, replay=None, write=None):
    """Start packet monitor and ARP scanner in background"""
    monitor = AdvancedPacketMonitor(interface=interface)
    if write:
        from scapy.utils import PcapWriter
        monitor.packet_writer = PcapWriter(write, append=True, sync=True)
        print(f"[+] Saving captured packets to {write}")
    if replay:
        Thread(target=monitor.replay_file, args=(replay,), daemon=True).start()
        return

    # Start ARP Scanner
    scanner = ARPScanner(interface)
    scanner.start()

    # Start Packet Monitor
    capture_thread = Thread(target=monitor.start, daemon=True)
    capture_thread.start()

def main():
    import argparse
    import sys

    # Offline mode: full raw-text analysis of a capture file, no dashboard, no root needed
    if '--pcap' in sys.argv or any(a.startswith('--pcap=') for a in sys.argv):
        p = argparse.ArgumentParser(description='Advanced Packet Monitor - offline PCAP analysis')
        p.add_argument('--pcap', required=True, metavar='FILE', help='pcap/pcapng file to analyze')
        pcap_analyzer.add_cli_args(p)
        args = p.parse_args()
        pcap_analyzer.run_cli(args, args.pcap)
        return

    parser = argparse.ArgumentParser(description='Advanced Packet Monitor')
    parser.add_argument('--interface', '-i', help='Network interface')
    parser.add_argument('--port', '-p', type=int, default=9000, help='Web server port')
    parser.add_argument('--host', default='0.0.0.0', help='Web server bind address (default 0.0.0.0)')
    parser.add_argument('--pcap', metavar='FILE',
                        help='Analyze a pcap/pcapng file and print EVERYTHING as raw text (see --pcap --help)')
    parser.add_argument('--replay', metavar='FILE', help='Load a pcap/pcapng into the live dashboard instead of sniffing')
    parser.add_argument('--write', '-w', metavar='FILE', help='Also save every captured packet to this pcap file')

    args = parser.parse_args()

    print("\n" + "="*80)
    print("Advanced Packet Monitor - Complete Network Analysis")
    print("="*80)

    start_monitor(interface=args.interface, replay=args.replay, write=args.write)

    print(f"[+] Web dashboard: http://localhost:{args.port}")
    print("[+] PCAP analysis: open the PCAP tab in the dashboard, or run with --pcap FILE")
    print("[+] Press Ctrl+C to stop")
    print("="*80 + "\n")

    app.run(host=args.host, port=args.port, debug=False, threaded=True)

if __name__ == "__main__":
    main()
