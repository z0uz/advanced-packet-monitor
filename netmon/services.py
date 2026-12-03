"""Domain/port to service mapping and human-readable activity"""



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
