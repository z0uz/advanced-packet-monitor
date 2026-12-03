# 🤖 AI Analysis Setup with Ollama

## What is AI Analysis?

The AI analyzes your network traffic in real-time and provides:
- 🔒 **Security threat detection**
- 📊 **Traffic pattern analysis**
- 💡 **Network health insights**
- ⚡ **Real-time recommendations**

## Install Ollama

### Linux:
```bash
curl -fsSL https://ollama.com/install.sh | sh
```

### Mac:
Download from: https://ollama.com/download

### Windows:
Download from: https://ollama.com/download

## Setup

### 1. Start Ollama Server
```bash
ollama serve
```

### 2. Pull a Model (Choose One)
```bash
# Recommended - Fast and good
ollama pull llama2

# Alternative - More accurate
ollama pull mistral

# Alternative - Code-focused
ollama pull codellama
```

### 3. Start Network Monitor
```bash
sudo ./start_complete_monitor.sh
```

### 4. Open Dashboard
```
http://localhost:9000
```

Look for the **🤖 AI ANALYSIS** box in the bottom-right corner!

## How It Works

1. **Every 30 seconds**, the AI analyzes:
   - Total packets and devices
   - Protocol distribution
   - Security alerts
   - DNS queries
   - Traffic patterns

2. **AI provides**:
   - Summary of network status
   - Security threats detected
   - Insights and recommendations

3. **Updates automatically** in the bottom-right corner

## AI Corner Features

### **Summary**
Brief analysis of your network status

### **Threats** (Red)
Security concerns detected:
- Port scans
- Unusual activity
- Suspicious patterns

### **Insights** (Green)
Positive findings:
- Network health
- Normal behavior
- Recommendations

## Without Ollama

If Ollama is not running, you'll see:
```
⚠️ Ollama not running. Start with: ollama serve
```

The monitor still works perfectly, just without AI analysis!

## Customize AI Model

Edit `advanced_packet_monitor.py`:
```python
class AIAnalyzer:
    def __init__(self, ollama_url='http://localhost:11434'):
        self.model = 'llama2'  # Change to 'mistral' or 'codellama'
```

## Troubleshooting

### "Ollama not running"
```bash
# Start Ollama
ollama serve

# Check if running
curl http://localhost:11434/api/tags
```

### "AI analysis error"
- Check Ollama is running
- Make sure model is pulled
- Check port 11434 is not blocked

### "Analysis too slow"
- Use a smaller model (llama2)
- Increase analysis interval in code
- Use faster hardware

## Example AI Output

```
🤖 AI ANALYSIS

Network appears healthy with normal traffic patterns. 
16 devices detected with primarily HTTPS traffic. 
No immediate security threats identified. 
Recommend monitoring the recent port scan alerts.

⚠ THREATS
• Potential security concerns detected

💡 INSIGHTS
• Network appears healthy
• Traffic patterns normal

Last updated: 19:05:23
```

## Benefits

- ✅ **Automated analysis** - No manual review needed
- ✅ **Real-time insights** - Updates every 30 seconds
- ✅ **Security focus** - Highlights threats
- ✅ **Easy to understand** - Plain language
- ✅ **Always learning** - AI improves over time

Enjoy AI-powered network monitoring! 🚀
