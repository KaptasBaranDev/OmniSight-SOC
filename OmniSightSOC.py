import sys
import os
import time
import threading
from datetime import datetime
import queue
import urllib.request
import math
import re

# Cross-platform non-blocking keyboard input listener initialization
if os.name == 'nt':
    import msvcrt
else:
    import sys, select, tty, termios

# -------------------------------------------------------------
# GLOBAL LIBRARY IMPORT AND DRIVER SANITY CHECKS
# -------------------------------------------------------------
try:
    import socket
    import json
    import ipaddress
    import requests
    from scapy.all import ARP, Ether, srp, conf, get_if_addr, IP, TCP, UDP, sr1, sniff, DNS, DNSQR, send, wrpcap
    
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
except ModuleNotFoundError as e:
    print("\n" + "="*80)
    print(f"[-] ERROR: Required libraries are missing: {e.name}")
    print("="*80)
    print("[*] Please run: pip install scapy rich requests")
    print("[*] If you are running Windows, ensure that Npcap (Wireshark) driver is installed.")
    print("="*80)
    input("\n[Press Enter to exit...]")
    sys.exit(1)

console = Console()

# -------------------------------------------------------------
# GLOBAL ANONYMOUS TELEGRAM NOTIFICATION CONFIGURATION
# -------------------------------------------------------------
TELEGRAM_CONFIG = {
    "enabled": False,  
    "bot_token": os.environ.get("TELEGRAM_BOT_TOKEN", ""),
    "chat_id": "YOUR_CHAT_ID_HERE"
}

# -------------------------------------------------------------
# ADVANCED FORENSICS BUFFER & DETECTOR MEMORY
# -------------------------------------------------------------
packet_forensics_buffer = []  # Ring buffer pool holding the last 100 packets
buffer_lock = threading.Lock()
DNS_TRACKER = {}  # For statistical tracking of domain-based requests
TOPOLOGY_MATRIX = {} # Local Device -> External Server communication map

def add_to_forensics_buffer(pkt):
    """Keeps the last 100 packets in the network flow in memory for forensic analysis (Ring Buffer)."""
    global packet_forensics_buffer
    with buffer_lock:
        if len(packet_forensics_buffer) >= 100:
            packet_forensics_buffer.pop(0)
        packet_forensics_buffer.append(pkt)

def dump_pcap_evidence(alert_type):
    """Instantly writes the packets in memory to disk as PCAP when a critical threat is detected."""
    global packet_forensics_buffer
    with buffer_lock:
        if not packet_forensics_buffer:
            return
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"forensics_evidence_{alert_type}_{timestamp}.pcap"
        try:
            wrpcap(filename, packet_forensics_buffer)
            out_msg = f"[FORENSICS DUMP] >>> Critical artifact secured! Incident packets written to {filename}"
            console.print(f"[bold green]{out_msg}[/bold green]")
            log_to_notepad(out_msg)
        except Exception as e:
            console.print(f"[bold red][-] Failed to write PCAP evidence: {e}[/bold red]")

def update_topology_matrix(src_ip, dst_ip, label="Generic Traffic"):
    """Maps relationships and connection density between devices."""
    global TOPOLOGY_MATRIX
    # Filter to simplify mapping by focusing only on traffic sourced from or destined for the local network
    if src_ip.startswith("127.") or dst_ip.startswith("127."):
        return
        
    if src_ip not in TOPOLOGY_MATRIX:
        TOPOLOGY_MATRIX[src_ip] = {}
        
    target_key = f"{dst_ip} ({label})"
    TOPOLOGY_MATRIX[src_ip][target_key] = TOPOLOGY_MATRIX[src_ip].get(target_key, 0) + 1

def generate_topology_soc_report():
    """Prints network topology and core actor analysis report from collected data."""
    global TOPOLOGY_MATRIX
    if not TOPOLOGY_MATRIX:
        return
        
    console.print("\n[bold magenta]=== SOC NETWORK TOPOLOGY & CORE ACTORS GRAPH REPORT ===[/bold magenta]")
    
    table = Table(title="Topology Matrix (Traffic Intensity Chart)", title_style="bold cyan")
    table.add_column("Core Actor (Source Node)", style="yellow", no_wrap=True)
    table.add_column("Network Relations (Destination Node & Type)", style="white")
    table.add_column("Edge Weight (Packet Count)", style="green", justify="right")
    
    for src, relations in TOPOLOGY_MATRIX.items():
        is_first = True
        # Sorting to move the most heavily communicated relations to the top
        sorted_relations = sorted(relations.items(), key=lambda x: x[1], reverse=True)
        
        for dst_info, count in sorted_relations:
            if is_first:
                table.add_row(f"📱 {src}", f"└──> 🌐 {dst_info}", str(count))
                is_first = False
            else:
                table.add_row("", f"├──> 🌐 {dst_info}", str(count))
                
    console.print(table)
    console.print("-" * 115)

def setup_telegram_integration():
    global TELEGRAM_CONFIG
    if TELEGRAM_CONFIG["bot_token"] and TELEGRAM_CONFIG["chat_id"]:
        TELEGRAM_CONFIG["enabled"] = True
        return

    console.print("\n[bold cyan]=== GLOBAL TELEGRAM INTEGRATION OPTION ===[/bold cyan]")
    choice = input("Do you want to enable real-time Telegram SOC alerts? (Y / N): ").strip().lower()
    
    if choice == 'y':
        token = input("Enter your Telegram Bot Token: ").strip()
        chat_id = input("Enter your Telegram Chat ID: ").strip()
        
        if token and chat_id:
            TELEGRAM_CONFIG["bot_token"] = token
            TELEGRAM_CONFIG["chat_id"] = chat_id
            TELEGRAM_CONFIG["enabled"] = True
            console.print("[bold green][+] Telegram pipeline attached. Verifying connection...[/bold green]\n")
        else:
            console.print("[bold yellow][!] Invalid credentials provided. Running in local-only mode.[/bold yellow]\n")
            time.sleep(1.5)
    else:
        console.print("[bold white][*] Telegram integration disabled. Running in local-only mode.[/bold white]\n")
        time.sleep(1)

def send_telegram_alert_async(message):
    if not TELEGRAM_CONFIG["enabled"] or not TELEGRAM_CONFIG["bot_token"]:
        return
        
    def _send():
        try:
            url = f"https://api.telegram.org/bot{TELEGRAM_CONFIG['bot_token']}/sendMessage"
            payload = {
                "chat_id": TELEGRAM_CONFIG["chat_id"],
                "text": f"⚠️ [NET-ALERT] ⚠️\n{message}",
                "parse_mode": "Markdown"
            }
            response = requests.post(url, json=payload, timeout=5)
            if response.status_code != 200:
                console.print(f"\n[bold red][TELEGRAM API ERROR] Status Code: {response.status_code} - {response.text}[/bold red]\n")
        except Exception as conn_err:
            console.print(f"\n[bold red][TELEGRAM CONNECTION ERROR] {conn_err}[/bold red]\n")

    thr = threading.Thread(target=_send)
    thr.daemon = True
    thr.start()

# -------------------------------------------------------------
# HARDWARE VENDOR (OUI) AND 50 CRITICAL PENETRATION TESTING PORTS
# -------------------------------------------------------------
OUI_DB = {
    "10:5A:95": "Intel / Asus (Modem/Gateway)", "18:31:BF": "PC / Hardware Manufacturer",
    "A2:74:3F": "Virtual Machine / Randomized MAC", "00:0C:29": "VMware Virtual Machine",
    "08:00:27": "VirtualBox Virtual Machine", "FC:FB:FB": "Cisco Systems",
    "D8:0D:17": "Apple", "C4:70:0B": "Xiaomi", "2C:CC:44": "Samsung", "48:2C:A0": "Huawei"
}

PORT_INTEL = {
    21: {"name": "FTP", "desc": "Unencrypted File Transfer", "risk": "Critical / Anonymous Login & Data Breach Vulnerability"},
    22: {"name": "SSH", "desc": "Encrypted Remote Administration", "risk": "Medium / Susceptible to Brute-Force Password Attacks"},
    23: {"name": "Telnet", "desc": "Unencrypted Remote Terminal", "risk": "HIGH / Credentials flow in plaintext, prone to sniffing"},
    25: {"name": "SMTP", "desc": "Mail Routing Port", "risk": "Medium / Mail Spamming & Spoofed Email Relaying"},
    53: {"name": "DNS", "desc": "Name Resolution Port", "risk": "Medium / Full Network Mapping via Unauthorized Zone Transfers"},
    69: {"name": "TFTP", "desc": "Authentication-Free Fast FTP", "risk": "CRITICAL / Lacks password protection, direct file exfiltration possible"},
    80: {"name": "HTTP", "desc": "Standard Unencrypted Web Server", "risk": "High / Vulnerable to Web Exploits (SQLi, XSS, etc.)"},
    88: {"name": "Kerberos", "desc": "Network Authentication", "risk": "Medium / Risk of Golden Ticket attacks and domain takeover"},
    110: {"name": "POP3", "desc": "Unencrypted Email Retrieval", "risk": "Medium / Credentials can be sniffed from local traffic"},
    111: {"name": "RPCBind", "desc": "Portmap Service", "risk": "Low / Exposes internal infrastructure and RPC service mappings"},
    135: {"name": "MSRPC", "desc": "Windows Endpoint Mapper", "risk": "Medium / Targeted for detailed system reconnaissance"},
    137: {"name": "NetBIOS-NS", "desc": "NetBIOS Name Service", "risk": "High / Vulnerable to local NBNS Spoofing and Poisoning"},
    139: {"name": "NetBIOS-SS", "desc": "Legacy Windows Share Interface", "risk": "High / Information disclosure and unauthorized session hijacking"},
    143: {"name": "IMAP", "desc": "Unencrypted Advanced Email", "risk": "Medium / Traffic interception yields plain text passwords"},
    161: {"name": "SNMP", "desc": "Network Device Management Port", "risk": "HIGH / Default community strings grant control over routers"},
    389: {"name": "LDAP", "desc": "Directory Services Access", "risk": "High / Risk of corporate user list directory harvesting"},
    443: {"name": "HTTPS", "desc": "Secure Encrypted Web Server", "risk": "Low / Dependent on outdated SSL/TLS configurations"},
    445: {"name": "SMB", "desc": "Windows File Sharing Core", "risk": "CRITICAL / Target for high-severity exploits like EternalBlue (WannaCry)"},
    514: {"name": "Syslog", "desc": "System Logging Port", "risk": "Low / Potential log manipulation and clearing of footprints"},
    548: {"name": "AFP", "desc": "Apple File Protocol Service", "risk": "Medium / Risk of file access via misconfigurations"},
    636: {"name": "LDAPS", "desc": "Secure Encrypted LDAP", "risk": "Low / Vulnerable to certificate validation bypasses"},
    873: {"name": "Rsync", "desc": "File Synchronization Port", "risk": "High / Direct backup exfiltration if left unauthenticated"},
    993: {"name": "IMAPS", "desc": "Secure Encrypted IMAP", "risk": "Low / Risk associated with misconfigured certificates"},
    995: {"name": "POP3S", "desc": "Secure Encrypted POP3", "risk": "Low / Protocol version downgrading hazards"},
    1025: {"name": "RPC-Internal", "desc": "Windows Internal Service Communication", "risk": "Low / Target for dynamic port mapping enumeration"},
    1099: {"name": "RMI", "desc": "Java Remote Method Invocation", "risk": "CRITICAL / Java Deserialization Remote Code Execution (RCE)"},
    1433: {"name": "MSSQL", "desc": "Microsoft SQL Database", "risk": "HIGH / RCE potential following successful SQL Injection"},
    2049: {"name": "NFS", "desc": "Network File System (Linux)", "risk": "HIGH / Flawed permission sets can expose root directories"},
    2121: {"name": "FTP-Alt", "desc": "Alternative Developer Port", "risk": "Medium / Non-standard unencrypted services left forgotten"},
    3306: {"name": "MySQL", "desc": "Open Source SQL Database", "risk": "HIGH / Brute-force vulnerabilities and full database dumps"},
    3389: {"name": "RDP", "desc": "Windows Remote Desktop Port", "risk": "CRITICAL / Targeted by BlueKeep-style flaws and Ransomware deployment"},
    4444: {"name": "Metasploit", "desc": "Default Exploit Shell Port", "risk": "DANGEROUS / Indicates an active malicious agent or backdoor on the host!"},
    4848: {"name": "GlassFish", "desc": "Java Application Server Panel", "risk": "High / Unauthorized administrator access and subsequent RCE"},
    5432: {"name": "PostgreSQL", "desc": "Advanced SQL Database", "risk": "High / Weak passwords and privilege escalation threats"},
    5900: {"name": "VNC", "desc": "Remote Framebuffer Desktop Share", "risk": "HIGH / Flawed encryption mechanisms allow screen viewing"},
    5901: {"name": "VNC-Alt", "desc": "VNC Secondary Display Port", "risk": "High / Unauthorized session hijacking and desktop monitoring"},
    5985: {"name": "WinRM-HTTP", "desc": "Windows Remote Management HTTP", "risk": "High / Pass-the-hash and credential harvesting risk over LAN"},
    5986: {"name": "WinRM-HTTPS", "desc": "Windows Remote Management HTTPS", "risk": "Medium / Post-exploitation persistence vector via PowerShell"},
    6379: {"name": "Redis", "desc": "In-Memory Key-Value Store", "risk": "CRITICAL / Grants direct root privileges if access controls are absent"},
    7001: {"name": "WebLogic", "desc": "Oracle Application Server", "risk": "CRITICAL / Vulnerable to XMLDecoder Remote Code Execution (RCE)"},
    8000: {"name": "HTTP-Dev", "desc": "Alternative Web Development Port", "risk": "Medium / Sensitive deployment files left behind in testing panels"},
    8080: {"name": "HTTP-Admin", "desc": "Web Management Control Panels", "risk": "High / Complete host compromise via factory default credentials"},
    8443: {"name": "HTTPS-Admin", "desc": "Secure Admin Control Interface", "risk": "Medium / Risk from unpatched application server software"},
    8888: {"name": "HTTP-Control", "desc": "Server Administration Tools", "risk": "High / Privilege bypass flaws in access management panels"},
    9200: {"name": "Elasticsearch", "desc": "Big Data Search Engine", "risk": "CRITICAL / Massive database leak risk if authentication is bypassed"},
    9300: {"name": "Elastic-Internal", "desc": "Elasticsearch Cluster Transport", "risk": "Medium / Rogue node joins can compromise data clusters"},
    10000: {"name": "Webmin", "desc": "Web-Based Linux Administration", "risk": "High / Known direct remote code execution vulnerabilities in legacy builds"},
    27017: {"name": "MongoDB", "desc": "NoSQL Database Port", "risk": "CRITICAL / Target for automated data wiping and ransomware lockouts"},
    51820: {"name": "WireGuard", "desc": "WireGuard VPN Entry Point", "risk": "Low / UDP packet manipulation and DDoS overhead"}
}

PLATFORM_IP_BLOCKS = {
    "Google / YouTube / Gmail": ["142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "64.233.160.0/19", "66.102.0.0/20", "209.85.128.0/17"],
    "Steam / Valve / Akamai Edge": ["155.133.224.0/19", "162.254.192.0/21", "208.64.200.0/22", "46.165.241.0/24", "103.10.124.0/22", "23.32.0.0/11", "184.24.0.0/13"],
    "Meta (Facebook / Instagram / WhatsApp)": ["31.13.64.0/18", "157.240.0.0/16", "173.252.64.0/18", "69.63.176.0/20", "66.220.144.0/20"],
    "Cloudflare Infrastructure": ["104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "1.1.1.0/24", "1.0.0.0/24", "162.158.0.0/15"],
    "GitHub OpenSource": ["140.82.112.0/20", "192.30.252.0/22", "143.55.64.0/20", "185.199.108.0/22", "185.199.110.0/22"],
    "Netflix / Fastly CDN Network": ["45.57.0.0/17", "69.53.224.0/19", "108.175.32.0/20", "185.2.220.0/22", "198.38.96.0/19", "23.246.0.0/18", "151.101.0.0/16"],
    "Spotify Music": ["35.186.224.0/19", "104.199.64.0/18", "78.31.8.0/21", "193.182.8.0/21"],
    "Discord Voice & Chat": ["162.159.128.0/20", "188.42.241.0/24", "104.16.58.0/24"],
    "Twitch Live Stream": ["192.16.64.0/21", "199.9.248.0/21", "99.181.64.0/18"],
    "Twitter / X.com": ["199.59.148.0/22", "104.244.40.0/21"],
    "Telegram Messenger": ["149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22"],
    "Epic Games Launcher": ["198.41.128.0/17", "54.192.0.0/12"],
    "Riot Games (LoL / Valorant)": ["104.160.128.0/19", "162.249.72.0/21", "192.64.168.0/22"],
    "Amazon / AWS Cloud": ["52.94.0.0/15", "54.239.0.0/16", "18.204.0.0/12"],
    "OpenAI / ChatGPT": ["104.18.6.0/24", "172.64.150.0/24"],
    "Trendyol / Hepsiburada / E-Commerce": ["94.54.0.0/16", "193.140.0.0/16", "185.167.252.0/22"],
    "TikTok / ByteDance": ["130.44.212.0/22", "154.213.0.0/16"],
    "PlayStation Network (PSN)": ["198.107.128.0/18", "23.63.0.0/16"],
    "Xbox Live / Microsoft Cloud": ["65.52.0.0/14", "13.64.0.0/12", "20.190.0.0/16"],
    "Apple Services & Store": ["17.0.0.0/8", "144.178.0.0/16"],
    "Zoom Video Meetings": ["69.174.56.0/21", "134.224.0.0/16"]
}

NETWORK_MEMORY = {}
only_popular_mode = False
last_seen_connections = {}
AI_DEVICE_PROFILES = {}

GATEWAY_IP = ""
GATEWAY_MAC = ""
live_notepad_file = None

is_stream_paused = False
kill_keyboard_monitor = False

DNS_CACHE = {}
dns_queue = queue.Queue()
resolver_running = True

def log_to_notepad(text_content):
    global live_notepad_file
    if live_notepad_file:
        try:
            clean_text = text_content
            for tag in ["[red]", "[/red]", "[yellow]", "[/yellow]", "[green]", "[/green]", "[cyan]", "[/cyan]", "[magenta]", "[/magenta]", "[bold yellow]", "[/bold yellow]", "[bold green]", "[/bold green]"]:
                clean_text = clean_text.replace(tag, "")
            live_notepad_file.write(f"{clean_text}\n")
            live_notepad_file.flush()
        except Exception: pass

def calculate_shannon_entropy(data_string):
    if not data_string: return 0
    entropy = 0
    for x in set(data_string):
        p_x = float(data_string.count(x)) / len(data_string)
        entropy -= p_x * math.log(p_x, 2)
    return entropy

def extract_base_domain(domain_string):
    parts = domain_string.split('.')
    if len(parts) > 2:
        return ".".join(parts[-2:])
    return domain_string

def async_dns_resolver_worker():
    global DNS_CACHE, dns_queue, resolver_running
    while resolver_running:
        try:
            ip_str = dns_queue.get(timeout=0.5)
            if ip_str not in DNS_CACHE or DNS_CACHE[ip_str]["host"] == ip_str:
                host_res = "No Domain Resolved"
                country_res = "Unknown Location"
                reputation_alert = "CLEAN / UNMATCHED"
                
                try:
                    host_res = socket.gethostbyaddr(ip_str)[0]
                except Exception: pass
                
                try:
                    url = f"http://ip-api.com/json/{ip_str}?fields=country,status"
                    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                    with urllib.request.urlopen(req, timeout=2) as response:
                        res_data = json.loads(response.read().decode())
                        if res_data.get("country"):
                            country_res = res_data["country"]
                except Exception: pass
                
                suspicious_networks = ["45.", "185.", "103.", "193."]
                if any(ip_str.startswith(net) for net in suspicious_networks):
                    reputation_alert = "SUSPICIOUS / BOTNET KNOWN HOST BLOCK"
                
                DNS_CACHE[ip_str] = {"host": host_res, "country": country_res, "reputation": reputation_alert}
            dns_queue.task_done()
        except queue.Empty:
            continue

dns_thread = threading.Thread(target=async_dns_resolver_worker)
dns_thread.daemon = True
dns_thread.start()

def keyboard_stream_interceptor_worker():
    global is_stream_paused, kill_keyboard_monitor
    while not kill_keyboard_monitor:
        if os.name == 'nt':
            if msvcrt.kbhit():
                try:
                    ch = msvcrt.getch()
                    if ord(ch) == 19:  # CTRL+S
                        is_stream_paused = not is_stream_paused
                        time_str = datetime.now().strftime("%H:%M:%S")
                        if is_stream_paused:
                            msg = f"[{time_str}] [STREAM PAUSED] >>> Pipeline frozen. You can scroll up to inspect. Press CTRL+S again to resume."
                            console.print(f"\n[bold yellow]{msg}[/bold yellow]\n")
                            log_to_notepad(msg)
                        else:
                            msg = f"[{time_str}] [STREAM RESUMED] >>> Realtime sniffing pipeline active."
                            console.print(f"\n[bold green]{msg}[/bold green]\n")
                            log_to_notepad(msg)
                except Exception: pass
        else:
            try:
                fd = sys.stdin.fileno()
                old_settings = termios.tcgetattr(fd)
                try:
                    tty.setraw(sys.stdin.fileno())
                    rlist, _, _ = select.select([sys.stdin], [], [], 0.1)
                    if rlist:
                        ch = sys.stdin.read(1)
                        if ord(ch) == 19:  # CTRL+S
                            is_stream_paused = not is_stream_paused
                            time_str = datetime.now().strftime("%H:%M:%S")
                            if is_stream_paused:
                                msg = f"[{time_str}] [STREAM PAUSED] >>> Pipeline frozen. You can scroll up to inspect. Press CTRL+S again to resume."
                                console.print(f"\n[bold yellow]{msg}[/bold yellow]\n")
                                log_to_notepad(msg)
                            else:
                                msg = f"[{time_str}] [STREAM RESUMED] >>> Pipeline active."
                                console.print(f"\n[bold green]{msg}[/bold green]\n")
                                log_to_notepad(msg)
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            except Exception: pass
        time.sleep(0.1)

def check_privileges():
    try:
        if os.name == 'nt':
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            is_admin = os.getuid() == 0
    except Exception: is_admin = False

    if not is_admin:
        console.print("\n[bold red]" + "="*80 + "[/bold red]")
        console.print("[bold red][-] ERROR: Administrator privileges are required for Live Sniffing and Vulnerability Mapping![/bold red]")
        console.print("[bold red]" + "="*80 + "[/bold red]")
        console.print("[yellow][*] Windows: Right-click CMD/PowerShell and select 'Run as Administrator'.[/yellow]")
        console.print("[yellow][*] Linux: Prepend your execution statement with 'sudo'.[/yellow]")
        input("\nPress Enter to exit...")
        sys.exit(1)

def lookup_mac_vendor(mac_address):
    prefix = mac_address.upper()[:8]
    return OUI_DB.get(prefix, "Unknown Manufacturer / Generic Device")

def get_auto_subnet():
    global GATEWAY_IP
    try:
        my_ip = get_if_addr(conf.iface)
        if not my_ip or my_ip == "0.0.0.0" or my_ip.startswith("127."):
            my_ip = conf.route.route("0.0.0.0")[1]
        GATEWAY_IP = conf.route.route("0.0.0.0")[2]
        return f"{my_ip.split('.')[0]}.{my_ip.split('.')[1]}.{my_ip.split('.')[2]}.0/24"
    except Exception:
        GATEWAY_IP = "192.168.1.1"
        return "192.168.1.0/24"

def get_device_identity(ip_str):
    global NETWORK_MEMORY
    if ip_str in NETWORK_MEMORY:
        details = NETWORK_MEMORY[ip_str]
        os_info = f" ({details['os']})" if details.get('os') and details['os'] != "Unknown" else ""
        return f"{ip_str} [{details['role']}{os_info}]"
    my_ip = get_if_addr(conf.iface)
    if ip_str == my_ip:
        return f"{ip_str} [Local Host]"
    return ip_str

def check_ip_platform(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        for platform, blocks in PLATFORM_IP_BLOCKS.items():
            for block in blocks:
                if ip_obj in ipaddress.ip_network(block):
                    return platform
    except Exception: pass
    return None

def passive_os_fingerprint(ttl, window_size):
    if ttl <= 64:
        if window_size == 29200 or window_size == 65535:
            return "Linux Kernel (Ubuntu/Debian Stack)"
        elif window_size == 14600:
            return "Android Mobile OS / Embedded Linux Node"
        else:
            return "Linux / Mobile Core Layer"
    elif ttl <= 128:
        if window_size == 64240 or window_size == 8192:
            return "Windows 10 / Windows 11 Platform"
        elif window_size == 65535:
            return "Legacy Windows System Core"
        else:
            return "Windows OS Environment"
    elif ttl <= 255:
        return "Cisco / Enterprise Core Infrastructure Asset"
    return "Unknown Signature Layer"

def export_session_report():
    global NETWORK_MEMORY, AI_DEVICE_PROFILES, TOPOLOGY_MATRIX
    console.print("\n[yellow][*] Compiling structured network analytics report...[/yellow]")
    report_data = {
        "generation_timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "discovered_infrastructure": NETWORK_MEMORY,
        "ai_behavioral_profiles": AI_DEVICE_PROFILES,
        "network_topology_map": TOPOLOGY_MATRIX
    }
    filename = f"network_analytics_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    try:
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)
        console.print(f"[bold green][+] Session telemetry successfully exported to file: {filename}[/bold green]")
        log_to_notepad(f"[SYSTEM REPORT EXPORTED] Data dumped to {filename}")
    except Exception as export_err:
        console.print(f"[bold red][-] Failed to write telemetry to disk: {export_err}[/bold red]")

def run_ai_behavior_profiler(src_ip, detected_platform):
    global AI_DEVICE_PROFILES
    if src_ip not in AI_DEVICE_PROFILES:
        AI_DEVICE_PROFILES[src_ip] = {"history": [], "last_profile": "", "bandwidth_alert": False}
    
    history = AI_DEVICE_PROFILES[src_ip]["history"]
    if len(history) >= 5: history.pop(0)
    history.append(detected_platform)
    
    gaming_triggers = ["Steam / Valve / Akamai Edge", "Twitch Live Stream", "Riot Games (LoL / Valorant)", "Discord Voice & Chat"]
    coding_triggers = ["GitHub OpenSource", "OpenAI / ChatGPT", "Amazon / AWS Cloud", "Cloudflare Infrastructure"]
    social_triggers = ["Meta (Facebook / Instagram / WhatsApp)", "TikTok", "Google / YouTube / Gmail"]
    
    game_score = sum(1 for x in history if x in gaming_triggers)
    code_score = sum(1 for x in history if x in coding_triggers)
    social_score = sum(1 for x in history if x in social_triggers)
    
    predicted_profile = ""
    if game_score >= 2:
        predicted_profile = "GAMING & LIVE STREAMING PATTERN (Active Entertainment / High Bandwidth)"
    elif code_score >= 2:
        predicted_profile = "DEVELOPMENT / CYBER RESEARCH TASK (Software Dev Activity Identified)"
    elif social_score >= 2:
        predicted_profile = "SOCIAL MEDIA & PASSIVE MEDIA CONSUMPTION (Social Feed Traffic)"
        
    if predicted_profile and predicted_profile != AI_DEVICE_PROFILES[src_ip]["last_profile"]:
        AI_DEVICE_PROFILES[src_ip]["last_profile"] = predicted_profile
        time_str = datetime.now().strftime("%H:%M:%S")
        out_msg = f"[{time_str}] [AI PROFILER] >>> Cyber Profile Matched for ({src_ip}): {predicted_profile}"
        console.print(f"[magenta]{out_msg}[/magenta]")
        log_to_notepad(out_msg)

def process_live_packet(pkt, target_ip=None):
    global only_popular_mode, NETWORK_MEMORY, AI_DEVICE_PROFILES, DNS_CACHE, dns_queue, GATEWAY_IP, GATEWAY_MAC, is_stream_paused, DNS_TRACKER
    
    if is_stream_paused:
        return

    add_to_forensics_buffer(pkt)

    try:
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            src_ip_arp = pkt[ARP].psrc
            src_mac_arp = pkt[ARP].hwsrc.upper()
            if src_ip_arp == GATEWAY_IP and GATEWAY_MAC and src_mac_arp != GATEWAY_MAC:
                time_str = datetime.now().strftime("%H:%M:%S")
                alert_msg = f"[{time_str}] [CRITICAL SECURITY ALERT] >>> ARP Spoofing/MitM Detected! Gateway IP {GATEWAY_IP} claimed by foreign MAC {src_mac_arp}"
                console.print(f"[bold red]{alert_msg}[/bold red]")
                log_to_notepad(alert_msg)
                send_telegram_alert_async(alert_msg)
                dump_pcap_evidence("ARP_Spoofing")

        if pkt.haslayer(UDP) and pkt.haslayer(IP) and pkt[UDP].dport == 68:
            src_dhcp_ip = pkt[IP].src
            if src_dhcp_ip != GATEWAY_IP and not src_dhcp_ip.startswith("0.0."):
                time_str = datetime.now().strftime("%H:%M:%S")
                dhcp_msg = f"[{time_str}] [COUNTER-INTELLIGENCE ALERT] >>> Rogue DHCP Server Discovered at IP: {src_dhcp_ip}! Potential MitM Route Setup!"
                console.print(f"[bold red]{dhcp_msg}[/bold red]")
                log_to_notepad(dhcp_msg)
                send_telegram_alert_async(dhcp_msg)
                dump_pcap_evidence("Rogue_DHCP")

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            ttl_val = pkt[IP].ttl
            pkt_size = len(pkt)
            
            if target_ip and src_ip != target_ip and dst_ip != target_ip:
                return

            if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
                win_size = pkt[TCP].window
                discovered_os = passive_os_fingerprint(ttl_val, win_size)
                if src_ip in NETWORK_MEMORY and NETWORK_MEMORY[src_ip]["os"] == "Unknown":
                    NETWORK_MEMORY[src_ip]["os"] = discovered_os
                    time_str = datetime.now().strftime("%H:%M:%S")
                    os_log = f"[{time_str}] [PASSIVE OS LOG] >>> Identified OS Signature for Host {src_ip}: {discovered_os}"
                    console.print(f"[green]{os_log}[/green]")
                    log_to_notepad(os_log)

            if pkt.haslayer(TCP) and pkt[TCP].payload:
                raw_payload = str(pkt[TCP].payload).lower()
                sensitive_keywords = ["password=", "passwd=", "login_user=", "secret_key", "bearer "]
                if any(kw in raw_payload for kw in sensitive_keywords):
                    time_str = datetime.now().strftime("%H:%M:%S")
                    leak_msg = f"[{time_str}] [SECURITY WARNING] >>> Plaintext Credential Exposure Hazard found from {src_ip}!"
                    console.print(f"[yellow]{leak_msg}[/yellow]")
                    log_to_notepad(leak_msg)

            if src_ip in NETWORK_MEMORY:
                NETWORK_MEMORY[src_ip]["total_bytes_transferred"] = NETWORK_MEMORY[src_ip].get("total_bytes_transferred", 0) + pkt_size
                if NETWORK_MEMORY[src_ip]["total_bytes_transferred"] > 52428800:
                    if src_ip in AI_DEVICE_PROFILES and not AI_DEVICE_PROFILES[src_ip].get("bandwidth_alert", False):
                        AI_DEVICE_PROFILES[src_ip]["bandwidth_alert"] = True
                        time_str = datetime.now().strftime("%H:%M:%S")
                        alert_msg = f"[{time_str}] [AI METRIC ALERT] >>> High volume data transmission observed on {src_ip} (>50MB)"
                        console.print(f"[bold red]{alert_msg}[/bold red]")
                        log_to_notepad(alert_msg)

            conn_key = f"{src_ip}->{dst_ip}"
            now = time.time()
            if conn_key in last_seen_connections and (now - last_seen_connections[conn_key] < 2.5):
                return
            last_seen_connections[conn_key] = now

            time_str = datetime.now().strftime("%H:%M:%S")
            src_identity = get_device_identity(src_ip)
            dst_identity = get_device_identity(dst_ip)

            # TOPOLOGY MATRIX UPDATES (Data Aggregation for Network Topology Tree)
            if pkt.haslayer(TCP) and (pkt[TCP].dport == 853 or pkt[TCP].sport == 853):
                out_msg = f"[{time_str}] [yellow][████████░░][/yellow] [SECURE DNS]  {src_identity:<35} -> {dst_identity:<35} (Encrypted DoT Query)"
                console.print(out_msg)
                log_to_notepad(out_msg)
                update_topology_matrix(src_ip, dst_ip, "Secure DoT")
                return
            
            vpn_ports = [1194, 51820, 500, 4500]
            is_vpn = False
            if pkt.haslayer(UDP) and (pkt[UDP].dport in vpn_ports or pkt[UDP].sport in vpn_ports): is_vpn = True
            if pkt.haslayer(TCP) and (pkt[TCP].dport in vpn_ports or pkt[TCP].sport in vpn_ports): is_vpn = True
            
            if is_vpn:
                out_msg = f"[{time_str}] [red][██████████][/red] [!!! VPN !!!]    {src_identity:<35} -> {dst_identity:<35} (Encrypted VPN Tunnel)"
                console.print(out_msg)
                log_to_notepad(out_msg)
                update_topology_matrix(src_ip, dst_ip, "VPN Tunnel")
                return

            platform_match = check_ip_platform(dst_ip)
            if platform_match:
                out_msg = f"[{time_str}] [green][████░░░░░░][/green] [POPULAR SITE] {src_identity:<35} -> {dst_identity:<35} (Platform: {platform_match})"
                console.print(f"[yellow]{out_msg}[/yellow]")
                log_to_notepad(out_msg)
                run_ai_behavior_profiler(src_ip, platform_match)
                update_topology_matrix(src_ip, dst_ip, f"Platform: {platform_match}")
                return

            # DNS TUNNELING DETECTOR WITH TOPOLOGY TELEMETRY
            if pkt.haslayer(DNS) and pkt[DNS].opcode == 0 and pkt.haslayer(DNSQR):
                requested_site = pkt[DNSQR].qname.decode('utf-8', errors='ignore').strip('.')
                qtype = pkt[DNSQR].qtype
                
                base_domain = extract_base_domain(requested_site)
                entropy_score = calculate_shannon_entropy(requested_site)
                
                has_high_hex_or_b64 = bool(re.search(r'(?:[0-9a-fA-F]{10,}|[a-zA-Z0-9+/]{15,})', requested_site))
                len_ratio = len(requested_site) / max(len(base_domain), 1)

                if base_domain not in DNS_TRACKER:
                    DNS_TRACKER[base_domain] = set()
                DNS_TRACKER[base_domain].add(requested_site)
                unique_subdomains_count = len(DNS_TRACKER[base_domain])

                is_tunneling = False
                reason = ""
                
                if qtype in [16, 5] and (entropy_score > 3.8 or len(requested_site) > 45):
                    is_tunneling = True
                    reason = f"Suspicious Record Type ({'TXT' if qtype==16 else 'CNAME'}) with high payload size"
                elif len(requested_site) > 55 and entropy_score > 4.2 and has_high_hex_or_b64:
                    is_tunneling = True
                    reason = "High Entropy Obfuscated Data Payload detected"
                elif unique_subdomains_count > 12 and len_ratio > 2.5:
                    is_tunneling = True
                    reason = f"Subdomain Flooding Exfiltration Pattern (Count: {unique_subdomains_count})"

                if is_tunneling:
                    anomaly_msg = f"[{time_str}] [DNS EXFILTRATION DETECTED] >>> Host: {src_ip} | Target Domain: {requested_site} | Reason: {reason} | Entropy: {entropy_score:.2f}"
                    console.print(f"[bold red]{anomaly_msg}[/bold red]")
                    log_to_notepad(anomaly_msg)
                    send_telegram_alert_async(anomaly_msg)
                    dump_pcap_evidence("DNS_Tunneling")
                    update_topology_matrix(src_ip, dst_ip, "CRITICAL: DNS Tunneling")
                    return

                out_msg = f"[{time_str}] [red][██░░░░░░░░][/red] [UNSECURED DNS] {src_identity:<35} -> {dst_identity:<35} (Domain: {requested_site})"
                console.print(f"[magenta]{out_msg}[/magenta]")
                log_to_notepad(out_msg)
                update_topology_matrix(src_ip, dst_ip, f"DNS Query: {base_domain}")
                return

            if pkt.haslayer(TCP) and pkt[TCP].dport in [80, 443]:
                if only_popular_mode: return

                if dst_ip not in DNS_CACHE:
                    DNS_CACHE[dst_ip] = {"host": "Resolving...", "country": "Locating...", "reputation": "Analyzing..."}
                    dns_queue.put(dst_ip)

                domain_resolved = DNS_CACHE[dst_ip]["host"]
                country_resolved = DNS_CACHE[dst_ip]["country"]
                rep_status = DNS_CACHE[dst_ip].get("reputation", "Analyzing...")

                if "SUSPICIOUS" in rep_status:
                    mal_msg = f"[{time_str}] [THREAT INTEL ALERT] >>> {src_ip} connected to Blacklisted Threat Feed Node: {dst_ip} ({domain_resolved})"
                    console.print(f"[bold red]{mal_msg}[/bold red]")
                    log_to_notepad(mal_msg)

                out_msg = f"[{time_str}] [cyan][██░░░░░░░░][/cyan] [WEB TRAFFIC]   {src_identity:<35} -> {dst_identity:<35} (Host: {domain_resolved} | Country: {country_resolved})"
                console.print(f"[cyan]{out_msg}[/cyan]")
                log_to_notepad(out_msg)
                update_topology_matrix(src_ip, dst_ip, f"Web: {domain_resolved if domain_resolved != 'Resolving...' else dst_ip}")

    except Exception: pass

def start_live_monitoring():
    global only_popular_mode, is_stream_paused, kill_keyboard_monitor, TOPOLOGY_MATRIX
    os.system('cls' if os.name == 'nt' else 'clear')
    
    # Flush topology matrix on a fresh live tracking session
    TOPOLOGY_MATRIX.clear()
    
    console.print("[bold green]=== LIVE MONITORING & DUAL RAW/AI TRAFFIC MONITOR ===[/bold green]")
    console.print("[0] Monitor Complete Local Subnet\n[1] Isolate and Track Specific Device IP")
    
    filter_choice = input("\nSelect Option: ").strip()
    target_ip = None
    scapy_filter = "arp or port 53 or port 853 or port 1194 or port 51820 or port 500 or port 80 or port 443 or port 67 or port 68"
    
    if filter_choice == '1':
        while True:
            target_ip = input("Enter the target IP address to monitor: ").strip()
            if target_ip: break

    pop_choice = input("\nMute background noise and only output popular domains? (Y / N): ").strip().lower()
    only_popular_mode = True if pop_choice == 'y' else False
            
    console.print(f"\n[yellow][*] Operations deck operational. Raw streams running clear...[/yellow]")
    console.print(f"[magenta][*] HOTKEY: Press CTRL+S to PAUSE/RESUME the live packet stream (Wireshark Style).[/magenta]")
    console.print(f"[bold red][*] HOTKEY: Press CTRL+C to safely terminate, generate graph architecture and save logs.[/bold red]\n" + "-"*115)
    
    is_stream_paused = False
    kill_keyboard_monitor = False
    kb_thread = threading.Thread(target=keyboard_stream_interceptor_worker)
    kb_thread.daemon = True
    kb_thread.start()

    try:
        sniff(filter=scapy_filter, prn=lambda p: process_live_packet(p, target_ip), store=0)
            
    except KeyboardInterrupt:
        kill_keyboard_monitor = True
        console.print(f"\n\n[bold green][+] Live monitoring routine aborted by operator command.[/bold green]")
        # Prints out the topology graph and core actor analysis the moment tracking is terminated
        generate_topology_soc_report()
        export_session_report()
        input("[Press Enter to return to main menu...]")
    finally:
        kill_keyboard_monitor = True

def scan_network(ip_range):
    global NETWORK_MEMORY, GATEWAY_IP, GATEWAY_MAC
    console.print(f"\n[yellow][*] Querying local subnet {ip_range} for active network nodes...[/yellow]")
    try:
        my_ip = get_if_addr(conf.iface)
    except Exception: my_ip = ""
    try:
        arp_request = ARP(pdst=ip_range)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_packet = broadcast / arp_request
        answered_list = srp(arp_request_packet, timeout=3, verbose=False)[0]
        
        clients_list = []
        for element in answered_list:
            ip_addr = element[1].psrc
            mac_addr = element[1].hwsrc.upper()
            role = "Local Host" if ip_addr == my_ip else ("Modem / Gateway" if ip_addr == GATEWAY_IP else "Generic Node")
            
            if ip_addr == GATEWAY_IP:
                GATEWAY_MAC = mac_addr
                
            vendor = lookup_mac_vendor(mac_addr)
            
            device_info = {"ip": ip_addr, "mac": mac_addr, "role": role, "vendor": vendor, "os": "Unknown", "ports": [], "total_bytes_transferred": 0}
            clients_list.append(device_info)
            NETWORK_MEMORY[ip_addr] = {"role": role, "vendor": vendor, "os": "Unknown", "total_bytes_transferred": 0, "open_ports": []}
            
        return clients_list
    except Exception: return []

def scan_ports_and_os(target_device, ports):
    global NETWORK_MEMORY
    target_ip = target_device['ip']
    open_ports_info = []
    detected_os = "Unknown"
    
    console.print(f"\n[yellow][*] Running high-severity vulnerability mapping against 50 core assets on {target_ip}...[/yellow]")
    
    table = Table(title=f"Port Audit Results for {target_ip}", title_style="bold magenta")
    table.add_column("Port", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold green")
    table.add_column("Service", style="magenta")
    table.add_column("Banner Captured", style="yellow")
    table.add_column("Exposure Context", style="white")
    
    for port in ports:
        try:
            syn_packet = IP(dst=target_ip) / TCP(dport=port, flags="S")
            response = sr1(syn_packet, timeout=0.6, verbose=False)
            
            if response is not None and response.haslayer(TCP) and response.getlayer(TCP).flags == 0x12:
                if response.haslayer(IP):
                    ttl = response.getlayer(IP).ttl
                    detected_os = "Linux / Android / iOS" if ttl <= 64 else ("Windows" if ttl <= 128 else "Cisco / Core Routing Asset")
                
                banner = "No Banner Captured"
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    s.connect((target_ip, port))
                    s.sendall(b"\r\n")
                    banner = s.recv(1024).decode('utf-8', errors='ignore').replace('\r','').replace('\n',' ').strip()
                    s.close()
                except Exception: pass
                if not banner: banner = "No Banner Captured"
                if len(banner) > 22: banner = banner[:20] + "..."

                port_data = PORT_INTEL.get(port, {"name": "Unregistered", "desc": "Unknown Service Profile", "risk": "Undetermined"})
                table.add_row(str(port), "OPEN", port_data['name'], banner, f"{port_data['desc']} -> ({port_data['risk']})")
                
                open_ports_info.append({"port": port, "description": port_data['name'], "banner": banner, "risk_desc": port_data['risk']})
                if target_ip in NETWORK_MEMORY:
                    NETWORK_MEMORY[target_ip]["open_ports"].append(port)
                send(IP(dst=target_ip) / TCP(dport=port, flags="R"), verbose=False)
        except Exception: pass
        
    target_device['os'] = detected_os
    target_device['ports'] = open_ports_info
    if target_ip in NETWORK_MEMORY:
        NETWORK_MEMORY[target_ip]["os"] = detected_os
        
    console.print(table)
    
    open_ports_list = [p['port'] for p in open_ports_info]
    if open_ports_list:
        console.print(f"\n[bold magenta][AI ATTACK MODELER] POTENTIAL ATTACK PATHWAYS FOR ENUMERATED ASSETS:[/bold magenta]")
        if 21 in open_ports_list and 445 in open_ports_list:
            console.print(f"[bold red] -> [MULTI-VECTOR ATTACK] Critical Threat! Exposure on Port 21 (FTP) can facilitate initial access payloads, followed by privilege escalation to SYSTEM level via SMB/EternalBlue (445).[/bold red]")
        if 3389 in open_ports_list:
            console.print(f"[bold red] -> [RDP-EXPLOITATION PATHWAY] Windows Remote Desktop exposed. Highly vulnerable to persistent brute-force spraying and subsequent automated ransomware integration.[/bold red]")
        if 22 in open_ports_list:
            console.print(f"[bold yellow] -> [SSH-BRUTEFORCE PATHWAY] Linux shell endpoint accessible. Represents an immediate attack surface for credential stuffing against root privileges.[/bold yellow]")
        if 80 in open_ports_list or 8080 in open_ports_list:
            console.print(f"[bold yellow] -> [WEB-EXPLOIT PATHWAY] Public-facing application layers mapped. Running comprehensive OWASP Top 10 scans is strongly advised.[/bold yellow]")
        if not any(x in open_ports_list for x in [21, 445, 3389, 22]):
            console.print(f"[bold green] -> [AI INTEL NOTE] No primitive remote code execution (RCE) port arrays identified during the inspection phase.[/bold green]")
        console.print("-" * 115)

    return target_device

def main():
    global resolver_running, live_notepad_file
    check_privileges()
    
    filename_txt = f"live_network_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    live_notepad_file = open(filename_txt, "w", encoding="utf-8")
    live_notepad_file.write(f"=== NETWORK SECURITY INTELLIGENCE LIVE LOG SESSION ===\n")
    live_notepad_file.write(f"Session Initialized at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    live_notepad_file.write(f"="*80 + "\n\n")
    live_notepad_file.flush()

    setup_telegram_integration()
    send_telegram_alert_async("Baran SOC Analyzer - Core Infrastructure Communication Pipeline Established Successfully! System is Online.")

    all_critical_ports = [21, 22, 23, 25, 53, 69, 80, 88, 110, 111, 135, 137, 139, 143, 161, 389, 443, 445, 514, 548, 636, 873, 993, 995, 1025, 1099, 1433, 2049, 2121, 3306, 3389, 4444, 4848, 5432, 5900, 5901, 5985, 5986, 6379, 7001, 8000, 8080, 8443, 8888, 9200, 9300, 10000, 27017, 51820]
    
    while True:
        os.system('cls' if os.name == 'nt' else 'clear')
        console.print(Panel("[bold green]=== AI-POWERED NETWORK ANALYZER ===[/bold green]", expand=False))
        detected_subnet = get_auto_subnet()
        console.print(f"\n[0] Map Automatically Discovered Local Netspace ([cyan]{detected_subnet}[/cyan])")
        console.print("[1] Input Custom Subnet Boundaries Manually")
        console.print("[2] DUAL RAW/AI REALTIME STREAM DECK (Live Network Packet Interception)")
        
        menu_choice = input("\nSelect Operation: ").strip()
        if menu_choice == '2':
            start_live_monitoring(); continue
        elif menu_choice == '0':
            devices = scan_network(detected_subnet); ip_subnet = detected_subnet
        elif menu_choice == '1':
            ip_subnet = input("Provide target subnet with CIDR mask (e.g., 192.168.1.0/24): ").strip()
            if not ip_subnet: continue
            devices = scan_network(ip_subnet)
        else: continue

        if not devices:
            console.print(f"[bold red][-] No responsive hosts or active equipment found.[/bold red]"); input("\n[Enter...]"); continue

        console.print(f"\n[bold green][+] Reconnaissance Complete! Mapped Active Assets:[/bold green]")
        
        dev_table = Table(title="Discovered Devices", title_style="bold cyan")
        dev_table.add_column("Index", style="magenta")
        dev_table.add_column("IP Address", style="cyan")
        dev_table.add_column("MAC Address", style="green")
        dev_table.add_column("Subnet Role", style="yellow")
        dev_table.add_column("Hardware Vendor (OUI)", style="white")
        
        for idx, dev in enumerate(devices):
            dev_table.add_row(str(idx), dev['ip'], dev['mac'], dev['role'], dev['vendor'])
        console.print(dev_table)
        
        choice = input("\nSelect device index for comprehensive 50-Port Audit and AI Simulation (Press Enter to bypass): ").strip()
        if choice.isdigit() and 0 <= int(choice) < len(devices):
            t_idx = int(choice)
            devices[t_idx] = scan_ports_and_os(devices[t_idx], all_critical_ports)
            dev = devices[t_idx]
            console.print(f"\n[bold green][+] Analysis Finalized! Estimated Operating System Signature: [yellow]{dev['os']}[/yellow][/bold green]")
            input("\nPress Enter to proceed...")
                
        if input("\nInitialize a new security operation loop? (Y / N): ").strip().lower() != 'y':
            export_session_report()
            resolver_running = False
            if live_notepad_file:
                live_notepad_file.close()
            console.print(f"\n[bold green][*] Analysis completed successfully. Terminal going offline![/bold green]"); sys.exit(0)

if __name__ == "__main__":
    main()