# AI-Powered Network Analyzer & Live SOC Deck
An advanced, cross-platform, multi-threaded network security reconnaissance and live traffic analysis tool driven by programmatic heuristics and passive profiling. This utility transforms raw network packet flows into structured security intelligence, combining active vulnerability mapping, anomaly detection, real-time alerting, and automated network topology graph generation.

## Core Features
### 1. Real-Time Packet Sniffing & Forensic Buffer
Dual Mode Sniffing: Allows capturing traffic across the entire local subnet or isolating/tracking a specific targeted host.

Forensic Ring Buffer: Continuously buffers the last 100 packets in a concurrent cyclic memory pool for post-incident investigation.

Automated Evidence Dump: Instantly writes artifacts from memory straight to disk as a .pcap file the second a critical threat (e.g., MitM, Rogue DHCP, DNS Tunneling) triggers.

Wireshark-Style Control: Supports inline playback management. Operators can freeze/resume the real-time stream dynamically using CTRL+S to inspect flowing buffers without breaking the listener.

### 2. Automated Network Reconnaissance & Asset Inventory
Subnet Discovery: Scans default local netspaces basins autonomously or accepts custom CIDR inputs (e.g., 192.168.1.0/24) via silent ARP broadcasting.

Hardware Fingerprinting: Resolves MAC addresses against an integrated OUI (Organizationally Unique Identifier) hardware database to flag vendor identities (Asus, Intel, VMware, Apple, Cisco, etc.).

Role Identification: Classifies active nodes dynamically based on gateway parameters and routing definitions (e.g., Gateway, Local Host, Generic Node).

### 3. Passive OS Fingerprinting & Traffic Labeling
TCP/IP Stack Fingerprinting: Analyzes TTL (Time to Live) values combined with TCP Window Sizes on incoming SYN handshakes to determine running operating systems (Linux Kernel, Android Core, Windows Environment, Cisco Infrastructure) completely passively.

Platform Network Mapping: Flags outbound connections heading toward prominent global cloud services, social media infrastructures, and CDNs (Google, Meta, Discord, Valve/Steam, Cloudflare, OpenAI, AWS, etc.) via pre-compiled subnet IP block grids.

### 4. AI-Driven Behavioral Profiling
Activity Pattern Modeling: Tracks historically recorded platform endpoints per client to deduce real-time usage signatures:

Gaming & Streaming Pattern

Development & Cyber Research Task

Social Media Consumption

AI Metric Anomalies: Triggers immediate telemetry alerts if any network host breaches high-volume bandwidth boundaries (>50MB total data transfer threshold).

### 5. Threat Intelligence & Cyber Anomaly Detection
ARP Spoofing Mitigation: Monitors ARP replies natively. Throws high-severity warning flags if foreign hardware attempts to poison or claim the active Gateway identity.

Rogue DHCP Discovery: Catches rogue DHCP responses from unapproved infrastructure servers trying to force malicious MitM route setups.

Credential Leak Warning: Inspections unencrypted TCP traffic payloads for plain-text password identifiers (password=, passwd=, secret_key, etc.) to mitigate exposure hazards.

DNS Tunneling & Data Exfiltration Detector: Computes mathematical Shannon Entropy over active queries alongside length ratios to catch high-entropy obfuscated payloads, suspicious record requests (TXT/CNAME), or subdomain flooding patterns.

Threat Intel Blacklist: Cross-references dynamic reverse DNS/Geo-IP tracking loops against known malicious host blocks, flagging connections tied to suspicious network segments.

### 6. Topology Graph Mapping & External Integration
SOC Graph Matrix: Computes dynamic traffic intensity grids capturing communication relationships between local edge nodes and outer web targets. Gives structural visual hierarchies on exit.

Telegram SOC Pipeline: Connects directly into private remote Telegram channels via custom bot integrations to pipe critical security incidents live straight to your mobile devices.

Telemetry Logging: Automatically mirrors runtime data structures into localized flat text files and dumps exhaustive multi-dimensional .json analytics sessions on safe teardown.

## Installation & Dependencies
### Prerequisites
This tool runs cross-platform (Windows, Linux, macOS) but requires root/administrator privileges because it opens raw network sockets.

On Windows, you must have Npcap (or Wireshark) installed:

Download Npcap and make sure to check "Install Npcap with WinPcap compatibility mode".

### Setup
Clone the repository:

Bash
git clone https://github.com/yourusername/network-analyzer.git
cd network-analyzer
Install the required Python libraries:

Bash
pip install scapy rich requests
## Usage Guide
### Step 1: Execution
Launch the terminal deck with administrative credentials. (Note: If your local filename contains spaces, ensure it is wrapped in quotes).

Windows (PowerShell / CMD as Admin):

PowerShell
python "OmniSight SOC"
Linux / macOS:

Bash
sudo python3 "OmniSight SOC"
### Step 2: Telegram Integration Configuration
Upon initialization, the tool will prompt you regarding live notification structures:

If you wish to route alerts directly to your phone, enter Y and provide your Telegram Bot Token and Chat ID.

Alternatively, pass N to operate purely within the local terminal viewports.

### Step 3: Selecting Operations
#### Option [0] & [1]: Subnet Reconnaissance & Vulnerability Auditing
Select 0 to scan your automatically detected home network range or 1 to provide custom ranges.

The terminal will print a scannable dashboard list containing all found live assets.

50-Port Deep Audit Tool: Input any device index from the list. The analyzer runs high-severity vulnerability mappings looking for critical open entry vectors (e.g., SSH, SMB/EternalBlue, RDP, Redis, Databases).

If overlapping vectors are found (e.g., FTP + SMB), the built-in AI Attack Modeler prints advanced multi-vector attack pathway summaries explaining exactly how a threat actor could pivot across those exposures.

#### Option [2]: Dual Raw/AI Real-Time Stream Deck
Enter 2 to boot up the live packet monitoring dashboard.

Select whether to monitor the entire subnet or bind the capture pipeline exclusively onto a singular target IP.

Decide whether to mute standard web traffic background noise and isolate popular domains only.

During Monitoring:

Press CTRL+S anytime to Freeze/Pause the running screen output to read historical traces safely. Press CTRL+S again to unfreeze the network engine.

Press CTRL+C to cleanly kill the capturing loop.

### Step 4: Session Teardown & Reports
When you interrupt the stream layer via CTRL+C or choose to close the app:

It immediately prints a structured SOC Network Topology & Core Actors Graph Report showing edge weights and relationship intensities.

It compiles all gathered session parameters and writes a full structured telemetry JSON configuration (network_analytics_[timestamp].json) along with flat logs (live_network_log_[timestamp].txt) directly to the execution directory.

## Codebase Architecture
async_dns_resolver_worker(): Background worker managing async queuing networks for low-latency Geo-IP tracking and hostname caching.

keyboard_stream_interceptor_worker(): Independent terminal polling engine capturing asynchronous key events to lock/unlock packet streams.

passive_os_fingerprint(): Direct mathematical evaluation mapping heuristics onto incoming TCP packet variables.

calculate_shannon_entropy(): Calculates string character diversity to identify obfuscated hex or base64 patterns indicating underlying DNS Exfiltration tactics.

## Disclaimer
This tool is developed strictly for educational purposes, authorized corporate auditing, and personal network security defensive analysis. Unorthodox implementation against external assets without explicit permission is highly discouraged. Use responsibly.

## License
Distributed under the MIT License. See LICENSE for details.
