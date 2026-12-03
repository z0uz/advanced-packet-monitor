"""Ollama-backed traffic analysis"""
from datetime import datetime
import json

import requests

from netmon import config



class AIAnalyzer:
    def __init__(self, ollama_url=config.OLLAMA_URL):
        self.ollama_url = ollama_url
        self.model = config.OLLAMA_MODEL
        self.last_analysis_time = None
        self.analysis_interval = 30  # Analyze every 30 seconds
        
    def list_models(self):
        """Return list of installed Ollama model names (empty if unreachable)."""
        try:
            response = requests.get(f"{self.ollama_url}/api/tags", timeout=2)
            if response.status_code == 200:
                return [m.get('name', '') for m in response.json().get('models', []) if m.get('name')]
        except Exception:
            pass
        return []

    def check_ollama(self):
        """Check if Ollama is running and resolve an installed model if the default is missing."""
        models = self.list_models()
        if not models:
            try:
                response = requests.get(f"{self.ollama_url}/api/tags", timeout=2)
                return response.status_code == 200
            except Exception:
                return False
        if self.model not in models:
            # Prefer an installed qwen model, otherwise fall back to the first available model
            qwen = next((m for m in models if 'qwen' in m.lower()), None)
            self.model = qwen or models[0]
        return True
    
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
                    'insights': insights,
                    'model': self.model,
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


    def analyze_pcap_summary(self, summary):
        """Threat assessment of an offline PCAP report summary (credential values are never sent)"""
        if not self.check_ollama():
            return {'error': f'Ollama is not reachable at {self.ollama_url} (start it with: ollama serve)'}
        prompt = ("You are a network security analyst. Below is a JSON summary of a packet capture produced by an "
                  "automated analyzer (credential values are redacted). Write a concise incident-style assessment:\n"
                  "SUMMARY: what this traffic is (2-3 sentences)\n"
                  "FINDINGS: bullet list of security-relevant observations, most severe first, citing IPs/domains\n"
                  "VERDICT: benign / suspicious / malicious, with confidence\n"
                  "NEXT STEPS: 2-4 concrete actions\n\n" + json.dumps(summary, default=str)[:12000])
        try:
            r = requests.post(f"{self.ollama_url}/api/generate",
                              json={'model': self.model, 'prompt': prompt, 'stream': False,
                                    'options': {'temperature': 0.3, 'num_predict': 700}},
                              timeout=180)
            r.raise_for_status()
            return {'analysis': r.json().get('response', '').strip(), 'model': self.model,
                    'generated': datetime.now().isoformat(timespec='seconds')}
        except Exception as e:
            return {'error': f'AI request failed: {e}'}


ai_analyzer = AIAnalyzer()
