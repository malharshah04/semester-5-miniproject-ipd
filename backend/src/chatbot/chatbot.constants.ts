export type CyberCategory =
  | 'MALWARE'
  | 'NETWORK_SECURITY'
  | 'WEB_SECURITY'
  | 'ACCOUNT_SECURITY'
  | 'SOCIAL_ENGINEERING'
  | 'SYSTEM_SECURITY'
  | 'CRYPTOGRAPHY'
  | 'SECURITY_MONITORING'
  | 'GENERAL_CYBERSECURITY'
  | 'LOG_ANALYSIS'
  | 'PREVENTION'
  | 'UNKNOWN';

export interface TerminologyEntry {
  term: string;
  category: CyberCategory;
  simpleDefinition: string;
  technicalDefinition: string;
  example?: string;
  securityRelevance?: string;
  aliases: string[];
}

export const CYBER_TERMINOLOGY: TerminologyEntry[] = [
  // ==========================================
  // 1. MALWARE
  // ==========================================
  {
    term: 'Malware',
    category: 'MALWARE',
    simpleDefinition: 'Short for "malicious software". It is any program or app created to harm, sneak into, or steal information from your device.',
    technicalDefinition: 'An umbrella term for any software intentionally designed to cause disruption, damage, or unauthorized access to a computer system, network, or server.',
    example: 'A downloaded game that secretly steals your passwords.',
    securityRelevance: 'Avoid downloading files from unknown or unverified sources, and keep antivirus software updated.',
    aliases: ['malware', 'malicious software', 'bad program']
  },
  {
    term: 'Virus',
    category: 'MALWARE',
    simpleDefinition: 'A digital parasite that attaches itself to legitimate files or programs and spreads from one file to another when you open them.',
    technicalDefinition: 'A type of malicious code or program written to alter the way a computer operates and designed to spread from one host to another by inserting its code into valid executable programs.',
    example: 'An infected Word document or .exe installer that copies harmful code into other programs on your hard drive.',
    securityRelevance: 'Scan all downloaded documents and attachments before opening them.',
    aliases: ['virus', 'computer virus']
  },
  {
    term: 'Worm',
    category: 'MALWARE',
    simpleDefinition: 'A self-spreading malicious program that crawls across computer networks automatically without needing human help or opening an infected file.',
    technicalDefinition: 'A standalone malware program that replicates itself in order to spread to other computers, typically utilizing network vulnerabilities and consuming bandwidth without host attachment.',
    example: 'A program that infects one office computer and automatically copies itself to all computers on the local Wi-Fi.',
    securityRelevance: 'Keep your operating system and network devices patched against known exploits.',
    aliases: ['worm', 'network worm']
  },
  {
    term: 'Trojan',
    category: 'MALWARE',
    simpleDefinition: 'A malicious program disguised as something harmless or useful (like a game or software update) that secretly installs malware once opened.',
    technicalDefinition: 'A non-self-replicating type of malware which appears to perform a desirable function for the user but facilitates unauthorized access to the user\'s system.',
    example: 'Downloading what looks like a free video player, but it secretly gives an attacker backdoor access.',
    securityRelevance: 'Only download software from official app stores and verified developer websites.',
    aliases: ['trojan', 'trojan horse', 'trojan:win32', 'trojan.generic']
  },
  {
    term: 'Ransomware',
    category: 'MALWARE',
    simpleDefinition: 'Extortion software that scrambles and locks your personal photos, files, and documents, demanding a ransom payment to unlock them.',
    technicalDefinition: 'A form of malware that encrypts a victim\'s files or locks system access, with the threat actor demanding payment (typically in cryptocurrency) in exchange for the decryption key.',
    example: 'A popup locking your screen stating "Your files are encrypted. Send $500 in Bitcoin to recover them."',
    securityRelevance: 'Maintain offline backups of all crucial files and never pay the ransom, as recovery is not guaranteed.',
    aliases: ['ransomware', 'file encryption threat', 'crypto-ransomware']
  },
  {
    term: 'Spyware',
    category: 'MALWARE',
    simpleDefinition: 'Hidden software that snoops on what you do online, monitors your keystrokes, or captures your camera without your knowledge.',
    technicalDefinition: 'Malicious software that secretly monitors and gathers information about an organization or individual without their consent and relays it to a third party.',
    example: 'An app that secretly logs every website you visit and copies your bank card numbers.',
    securityRelevance: 'Review installed apps regularly and check device permission settings.',
    aliases: ['spyware', 'snoopware', 'monitoring software']
  },
  {
    term: 'Adware',
    category: 'MALWARE',
    simpleDefinition: 'Unwanted software that floods your screen with intrusive pop-up ads and may redirect your browser to commercial sites.',
    technicalDefinition: 'Software that automatically displays or downloads unwanted advertising material when a user is online or using an application.',
    example: 'A browser plugin that constantly opens tabs with advertisements you did not ask for.',
    securityRelevance: 'Uninstall suspicious browser extensions and use ad-blocking security filters.',
    aliases: ['adware', 'popup software', 'ad injector']
  },
  {
    term: 'Rootkit',
    category: 'MALWARE',
    simpleDefinition: 'A deeply hidden set of hacking tools that gives an attacker administrator control while hiding itself from antivirus scanners.',
    technicalDefinition: 'A clandestine computer program designed to provide continued privileged root or administrative access to a computer while actively concealing its presence from the OS and scanners.',
    example: 'Malware that modifies low-level system files so Task Manager cannot see it running.',
    securityRelevance: 'Enable Secure Boot in UEFI firmware to prevent unauthorized early-boot code execution.',
    aliases: ['rootkit', 'bootkit', 'kernel rootkit']
  },
  {
    term: 'Keylogger',
    category: 'MALWARE',
    simpleDefinition: 'A spy program or hardware gadget that records every keystroke you type, capturing passwords, credit cards, and messages.',
    technicalDefinition: 'Surveillance technology used to monitor and record each keystroke typed on a specific computer\'s keyboard.',
    example: 'Typing your password into your banking website while a keylogger quietly records every letter and sends it away.',
    securityRelevance: 'Use a password manager with auto-fill and multi-factor authentication so typed credentials cannot be captured.',
    aliases: ['keylogger', 'keystroke logger', 'keystroke recorder']
  },
  {
    term: 'Botnet',
    category: 'MALWARE',
    simpleDefinition: 'An army of infected computers, routers, or smart devices controlled remotely by a criminal to launch massive attacks.',
    technicalDefinition: 'A network of private computers infected with malicious software and controlled as a group without the owners\' knowledge, usually for DDoS or spam campaigns.',
    example: 'Thousands of infected home routers commanded at once to overwhelm and crash a major bank\'s website.',
    securityRelevance: 'Change default passwords on home Wi-Fi routers and IoT devices.',
    aliases: ['botnet', 'zombie network', 'bot herd']
  },
  {
    term: 'Backdoor',
    category: 'MALWARE',
    simpleDefinition: 'A secret passageway left in a system that lets an unauthorized person slip into your device without entering standard passwords.',
    technicalDefinition: 'A covert method of bypassing normal authentication or encryption in a computer system, product, or embedded device.',
    example: 'A modified software utility containing hidden code allowing an outside attacker to log in anytime.',
    securityRelevance: 'Only use trusted, verified software and monitor open network ports.',
    aliases: ['backdoor', 'back door', 'trapdoor']
  },
  {
    term: 'Fileless Malware',
    category: 'MALWARE',
    simpleDefinition: 'Tricky malware that lives entirely in your computer\'s active memory (RAM) instead of saving files on the hard drive.',
    technicalDefinition: 'Malware that operates entirely in-memory and leverages legitimate native administrative tools (such as PowerShell or WMI) rather than dropping binaries to disk.',
    example: 'A malicious script injected into PowerShell that vanishes when you reboot the computer.',
    securityRelevance: 'Use behavioral detection and restrict script execution policies.',
    aliases: ['fileless malware', 'in-memory attack', 'living off the land']
  },
  {
    term: 'Cryptojacking',
    category: 'MALWARE',
    simpleDefinition: 'When a hacker secretly uses your computer\'s processor and electricity to mine cryptocurrency for themselves, making your machine slow.',
    technicalDefinition: 'The unauthorized use of a target\'s computing device or server to mine cryptocurrency via injected background scripts or malware.',
    example: 'Your computer fan suddenly roars at 100% speed while viewing a compromised webpage that mines Monero.',
    securityRelevance: 'Monitor unusually high CPU usage in Task Manager and keep browser protections enabled.',
    aliases: ['cryptojacking', 'crypto miner', 'coin miner']
  },
  {
    term: 'Dropper',
    category: 'MALWARE',
    simpleDefinition: 'A small helper program whose only purpose is to sneak past security and download or install the actual harmful malware payload.',
    technicalDefinition: 'A Trojan designed specifically to "drop" or install malicious files onto a target machine, often obfuscated to bypass perimeter inspection.',
    example: 'An innocuous-looking installer that secretly downloads ransomware in the background.',
    securityRelevance: 'Block unauthorized background download operations and use application whitelisting.',
    aliases: ['dropper', 'downloader trojan', 'stage 1 loader']
  },
  {
    term: 'Payload',
    category: 'MALWARE',
    simpleDefinition: 'The actual harmful action or code of an attack (such as wiping files or stealing passwords), as opposed to how it got there.',
    technicalDefinition: 'The component of a malicious attack or exploit module that performs the intended malicious action, distinct from transport or delivery mechanisms.',
    example: 'The ransomware code that starts encrypting files once the initial phishing email was opened.',
    securityRelevance: 'Defense-in-depth helps stop the payload even if the initial delivery slipped through.',
    aliases: ['payload', 'malicious payload', 'exploit payload']
  },
  {
    term: 'Quarantine',
    category: 'MALWARE',
    simpleDefinition: 'A secure holding area where antivirus software isolates a suspicious or harmful file so it can never run or hurt your system.',
    technicalDefinition: 'An isolated filesystem sandbox managed by security software to contain suspected malicious files, preventing execution while preserving them for analysis.',
    example: 'Windows Defender alerting: "Threat detected and quarantined - no action needed."',
    securityRelevance: 'Quarantined files are neutralized; do not restore them unless verified by a security professional.',
    aliases: ['quarantine', 'quarantined', 'isolated file']
  },
  {
    term: 'Signature-based Detection',
    category: 'MALWARE',
    simpleDefinition: 'How antivirus recognizes known threats by checking a library of unique digital "fingerprints" of known malware files.',
    technicalDefinition: 'A detection methodology that identifies malware by comparing file byte sequences or cryptographic hashes against a database of known threat signatures.',
    example: 'Antivirus instantly recognizing a known virus file because its MD5 or SHA256 hash is in the definition database.',
    securityRelevance: 'Signatures are reliable for known threats, but require continuous updates to catch new variants.',
    aliases: ['signature detection', 'hash match', 'antivirus definitions']
  },
  {
    term: 'Heuristic Detection',
    category: 'MALWARE',
    simpleDefinition: 'When antivirus spots suspicious patterns or code traits in a file that look like malware, even if it has never seen that exact file before.',
    technicalDefinition: 'An analytical detection technique examining code structure and suspicious characteristics to identify previously unknown malware or variants.',
    example: 'Antivirus warning you about a brand new file because it contains code routines typical of screen-stealers.',
    securityRelevance: 'Enables zero-day detection, though it may occasionally flag safe custom programs as false positives.',
    aliases: ['heuristic', 'heuristic detection', 'heuristic scan']
  },
  {
    term: 'Behavioral Detection',
    category: 'MALWARE',
    simpleDefinition: 'When security software watches what programs are actively doing and blocks them if they start acting like a threat (e.g. encrypting 50 files per second).',
    technicalDefinition: 'Dynamic analysis that evaluates programs based on their live runtime actions, API calls, process spawning, and filesystem behaviors.',
    example: 'Security software terminating an unknown app because it tried to overwrite system registry keys without permission.',
    securityRelevance: 'Essential for stopping zero-day ransomware before wide-scale damage occurs.',
    aliases: ['behavioral detection', 'behavior monitoring', 'runtime detection']
  },
  {
    term: 'False Positive',
    category: 'MALWARE',
    simpleDefinition: 'A false alarm where antivirus or security software mistakenly flags a completely safe and harmless program as a threat.',
    technicalDefinition: 'An error in binary classification where a test condition incorrectly indicates the presence of a threat or defect when none exists.',
    example: 'An antivirus program flagging an indie video game you downloaded as a Trojan because of how it is compressed.',
    securityRelevance: 'Verify suspicious files with tools like VirusTotal before choosing to bypass a warning.',
    aliases: ['false positive', 'false alarm', 'benign flagged']
  },

  // ==========================================
  // 2. NETWORK SECURITY
  // ==========================================
  {
    term: 'IP Address',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A unique digital address (a string of numbers like 192.168.1.1) given to every device on a network so they can find and talk to each other.',
    technicalDefinition: 'An Internet Protocol numerical label assigned to each device connected to a computer network that uses the IP for communication (IPv4 or IPv6).',
    example: 'Your home computer sending requests to web server IP 142.250.190.46 (Google).',
    securityRelevance: 'IP addresses can reveal general physical location and network provider.',
    aliases: ['ip address', 'ip', 'ipv4', 'ipv6']
  },
  {
    term: 'Public IP',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The external address of your home internet connection that the outside world sees on the public internet.',
    technicalDefinition: 'A globally routable IP address assigned by an Internet Service Provider (ISP) to a gateway or device that is directly accessible from the internet.',
    example: 'The IP address displayed when you check "What is my IP" in a web search.',
    securityRelevance: 'Never publish your public IP address unnecessarily, as it can be targeted for port scanning or DDoS.',
    aliases: ['public ip', 'external ip', 'wan ip']
  },
  {
    term: 'Private IP',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'An internal address used only within your private home or office network (typically starting with 192.168, 10., or 172.16).',
    technicalDefinition: 'An RFC 1918 non-globally routable IP address reserved for internal local area networks and shielded from the public internet by NAT.',
    example: 'Your home printer having the internal address 192.168.1.50.',
    securityRelevance: 'Private IPs cannot be contacted directly from the outside internet without port forwarding or a VPN.',
    aliases: ['private ip', 'internal ip', 'local ip', 'lan ip']
  },
  {
    term: 'MAC Address',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A permanent physical identification number stamped into your device\'s Wi-Fi or Ethernet chip by the manufacturer.',
    technicalDefinition: 'A Media Access Control identifier assigned to a network interface controller (NIC) for communications at the data link layer (Layer 2) of a network segment.',
    example: '00:1A:2B:3C:4D:5E identifying your laptop\'s Wi-Fi adapter.',
    securityRelevance: 'Modern smartphones randomize MAC addresses on Wi-Fi networks to prevent stores from tracking your physical movement.',
    aliases: ['mac address', 'hardware address', 'ethernet address']
  },
  {
    term: 'DNS',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The internet\'s phonebook. It translates easy human names like "google.com" into computer-friendly numbers like "142.250.190.46".',
    technicalDefinition: 'Domain Name System; a hierarchical distributed naming system that translates human-readable hostnames into numerical IP addresses.',
    example: 'Typing "wikipedia.org" and having DNS look up the destination server IP for your browser.',
    securityRelevance: 'Tampered DNS can silently redirect your browser to fraudulent lookalike websites.',
    aliases: ['dns', 'domain name system', 'dns lookup']
  },
  {
    term: 'DHCP',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A network service that automatically hands out IP addresses and settings to devices as soon as they join a Wi-Fi or wired network.',
    technicalDefinition: 'Dynamic Host Configuration Protocol; a network management protocol used on UDP/IP networks to dynamically assign IP addresses and configuration parameters to devices.',
    example: 'Connecting your phone to a coffee shop Wi-Fi and automatically receiving an IP without manual setup.',
    securityRelevance: 'Rogue DHCP servers can distribute malicious DNS settings to unsuspecting clients.',
    aliases: ['dhcp', 'dynamic host configuration protocol']
  },
  {
    term: 'TCP',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A reliable networking method that guarantees your data packets arrive in order and without missing pieces (used for web pages and emails).',
    technicalDefinition: 'Transmission Control Protocol; a connection-oriented, reliable transport layer protocol that provides ordered and error-checked delivery of a stream of bytes.',
    example: 'Downloading a file where every single byte must arrive intact without corruption.',
    securityRelevance: 'TCP handshakes can be abused by attackers in SYN flood denial-of-service attacks.',
    aliases: ['tcp', 'transmission control protocol']
  },
  {
    term: 'UDP',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A speedy networking method that sends data quickly without checking if every packet arrived (used for live video calls and online gaming).',
    technicalDefinition: 'User Datagram Protocol; a connectionless, lightweight transport protocol with minimal overhead and no delivery guarantee or error correction.',
    example: 'Streaming live voice chat in Discord or online gaming where speed matters more than occasional lost packets.',
    securityRelevance: 'UDP is vulnerable to IP spoofing and is frequently used in DNS/NTP amplification DDoS attacks.',
    aliases: ['udp', 'user datagram protocol']
  },
  {
    term: 'HTTP',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The original unencrypted protocol for viewing web pages. Anyone on the same Wi-Fi can spy on what you are reading or typing.',
    technicalDefinition: 'Hypertext Transfer Protocol; an application layer protocol for transmitting hypermedia documents in plaintext without cryptographic protection.',
    example: 'Browsing an old website where passwords or text are sent in readable plain English.',
    securityRelevance: 'Never enter passwords or credit card numbers on plain HTTP pages.',
    aliases: ['http', 'hypertext transfer protocol']
  },
  {
    term: 'HTTPS',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The secure version of HTTP (with a padlock icon in your browser). It scrambles all communication so nobody can spy on your credentials.',
    technicalDefinition: 'Hypertext Transfer Protocol Secure; an extension of HTTP utilizing Transport Layer Security (TLS) to encrypt all bidirectional client-server communications.',
    example: 'Shopping on an online store where the padlock confirms your payment info is encrypted in transit.',
    securityRelevance: 'Always ensure websites you log into use HTTPS to protect against eavesdropping.',
    aliases: ['https', 'secure http', 'padlock icon']
  },
  {
    term: 'SSL',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The older, deprecated security technology that used to encrypt internet traffic. It has now been replaced by the more modern TLS.',
    technicalDefinition: 'Secure Sockets Layer; an obsolete cryptographic protocol designed to provide communications security over a computer network, superseded by TLS.',
    example: 'Older systems referring to an "SSL certificate" which nowadays actually runs modern TLS.',
    securityRelevance: 'Legacy SSL protocols (SSLv2, SSLv3) are broken and should be disabled in servers.',
    aliases: ['ssl', 'secure sockets layer']
  },
  {
    term: 'TLS',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The modern, strong encryption standard that powers HTTPS, securing web browsing, emails, and online chats.',
    technicalDefinition: 'Transport Layer Security; an updated cryptographic protocol designed to provide communication privacy and data integrity between communicating computer applications.',
    example: 'TLS 1.3 protecting your banking session from network eavesdropping.',
    securityRelevance: 'Ensure servers support TLS 1.2 and TLS 1.3 with strong cipher suites.',
    aliases: ['tls', 'transport layer security', 'tls 1.2', 'tls 1.3']
  },
  {
    term: 'Port',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A numbered digital doorway on a computer (like door 80 for websites or door 443 for secure sites) that directs incoming traffic to the right app.',
    technicalDefinition: 'A 16-bit number (0-65535) identifying a specific process or network service to which network messages are forwarded.',
    example: 'Web servers listening on port 80 (HTTP) and port 443 (HTTPS) for incoming visitor connections.',
    securityRelevance: 'Unused ports should be closed or firewalled to prevent unauthorized services from being reached.',
    aliases: ['port', 'network port', 'port 80', 'port 443', 'port 22']
  },
  {
    term: 'Firewall',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A digital security guard that inspects incoming and outgoing network traffic and blocks anything suspicious or unauthorized.',
    technicalDefinition: 'A network security system that monitors and controls incoming and outgoing network traffic based on predetermined security rules.',
    example: 'Windows Defender Firewall blocking an unknown remote IP from trying to connect to your desktop.',
    securityRelevance: 'Keep your computer and router firewalls enabled at all times to prevent unsolicited inbound connections.',
    aliases: ['firewall', 'packet filter', 'windows firewall']
  },
  {
    term: 'Proxy',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'An intermediary middleman server that fetches web pages on your behalf, masking your original IP address from the final website.',
    technicalDefinition: 'A server application or appliance that acts as an intermediary for requests from clients seeking resources from servers that provide those resources.',
    example: 'A school proxy server filtering out unsafe websites before pages load for students.',
    securityRelevance: 'Be careful with free public proxies, as untrusted proxy owners can inspect unencrypted traffic.',
    aliases: ['proxy', 'proxy server', 'forward proxy']
  },
  {
    term: 'VPN',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'Virtual Private Network. It creates a secure, encrypted tunnel for your internet traffic, hiding your browsing and IP from public Wi-Fi snoopers.',
    technicalDefinition: 'An encrypted point-to-point connection mechanism established across the internet or untrusted network, encapsulating user packets.',
    example: 'Using a VPN at an airport coffee shop so nobody on the public Wi-Fi can spy on your data.',
    securityRelevance: 'VPNs protect your traffic on untrusted networks, but choose a reputable provider with a verified no-logs policy.',
    aliases: ['vpn', 'virtual private network']
  },
  {
    term: 'NAT',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'Network Address Translation. A router trick that lets dozens of devices in your home share one single public internet address.',
    technicalDefinition: 'A method of mapping multiple local private addresses to a single public IP address before transferring the information across the internet.',
    example: 'Your phone, laptop, and smart TV all surfing the web through your single home router public IP.',
    securityRelevance: 'NAT provides a basic inbound shield because outside devices cannot initiate connections directly to internal private IPs without explicit port rules.',
    aliases: ['nat', 'network address translation']
  },
  {
    term: 'Subnet',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A divided sub-section of a larger computer network, useful for grouping computers and keeping them organized and secure.',
    technicalDefinition: 'A logical subdivision of an IP network created by applying a subnet mask to segment broadcast domains.',
    example: 'Putting guest Wi-Fi users on a separate subnet so they cannot access office computers or files.',
    securityRelevance: 'Subnetting improves performance and enforces access control boundaries between untrusted devices.',
    aliases: ['subnet', 'subnet mask', 'subnetwork']
  },
  {
    term: 'Router',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The traffic director hardware in your home that connects all your devices together and guides data packets to and from the internet.',
    technicalDefinition: 'A networking device that forwards data packets between computer networks at Layer 3 using routing tables.',
    example: 'Your home Wi-Fi box routing YouTube video packets to your tablet.',
    securityRelevance: 'Change default administrative passwords on your router and keep its firmware updated.',
    aliases: ['router', 'wi-fi router', 'default gateway']
  },
  {
    term: 'Packet',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A small chunk of digital data into which files and messages are sliced before being sent across the internet, then reassembled at the destination.',
    technicalDefinition: 'A formatted unit of data carried by a packet-switched network, consisting of control information (headers) and user data (payload).',
    example: 'A high-resolution photograph sliced into hundreds of tiny packets that travel across the world and reassemble on your screen.',
    securityRelevance: 'Malicious packets can be crafted with bad headers or exploit code to crash unpatched systems.',
    aliases: ['packet', 'data packet', 'network packet']
  },
  {
    term: 'Packet Filtering',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A firewall rule that examines each individual data chunk and blocks or allows it based on its origin, destination, or port number.',
    technicalDefinition: 'A firewall mechanism that inspects header fields (source/destination IP, port, protocol) of packets against an access control list (ACL).',
    example: 'A firewall dropping all incoming packets addressed to port 23 (Telnet).',
    securityRelevance: 'A fundamental layer in network boundary defense.',
    aliases: ['packet filtering', 'packet filter', 'acl rule']
  },
  {
    term: 'Network Traffic',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'The total flow of digital messages, files, and packets traveling across a network at any given moment.',
    technicalDefinition: 'The amount and patterns of data moving across a network at a given point of time, measured in packets or bits per second.',
    example: 'Observing heavy network traffic during business hours as employees download files and attend video conferences.',
    securityRelevance: 'Unusual spikes in outbound traffic during off-hours can indicate malware exfiltrating stolen data.',
    aliases: ['network traffic', 'traffic flow', 'bandwidth usage']
  },
  {
    term: 'Port Scanning',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'When an attacker or auditor knocks on every digital door of a computer to see which services are open, listening, or vulnerable.',
    technicalDefinition: 'An automated reconnaissance technique probing a server or host for open ports and services using tools like Nmap.',
    example: 'An unauthorized scanner testing ports 21, 22, 80, 443, and 3389 on your server to find weak spots.',
    securityRelevance: 'Frequent port scans in firewall logs indicate reconnaissance; close unused ports and configure rate limiting.',
    aliases: ['port scanning', 'port scan', 'nmap scan']
  },
  {
    term: 'Intrusion Detection System (IDS)',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A digital burglar alarm that monitors network traffic and alerts administrators when it spots suspicious activity or attacks.',
    technicalDefinition: 'A device or software application that monitors a network or systems for malicious activity or policy violations and produces alerts.',
    example: 'An IDS sounding an alarm when someone attempts a known exploit against a web server.',
    securityRelevance: 'IDS provides critical visibility into attacks occurring on your network.',
    aliases: ['ids', 'intrusion detection', 'nids']
  },
  {
    term: 'Intrusion Prevention System (IPS)',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'Like an active security guard who not only spots an intruder, but immediately slams the door shut and blocks their connection.',
    technicalDefinition: 'A network security hardware/software device that continuously monitors network traffic, detects malicious activity, and actively terminates or drops abusive sessions.',
    example: 'An IPS automatically dropping incoming packets from an attacker trying to brute-force a login screen.',
    securityRelevance: 'Stops automated attacks in real time before they reach vulnerable end systems.',
    aliases: ['ips', 'intrusion prevention', 'inline ips']
  },
  {
    term: 'Network Segmentation',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'Splitting a large network into isolated zones so that if a hacker compromises one machine, they cannot reach the rest of the network.',
    technicalDefinition: 'An architectural security control dividing a computer network into smaller subnetworks to limit lateral movement and broadcast domains.',
    example: 'Putting smart lightbulbs and security cameras on a separate guest network away from your personal computer and NAS.',
    securityRelevance: 'Prevents an infected IoT gadget from spreading malware to personal computers and banking sessions.',
    aliases: ['network segmentation', 'network isolation', 'vlan segmentation']
  },
  {
    term: 'DDoS',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'Distributed Denial of Service. An attack where thousands of compromised computers flood a website with traffic until it crashes.',
    technicalDefinition: 'A malicious attempt to disrupt the normal traffic of a targeted server, service, or network by overwhelming the target with a flood of internet traffic from distributed sources.',
    example: 'A flood of fake requests crashing an online store on Black Friday so legitimate shoppers cannot visit.',
    securityRelevance: 'Use DDoS mitigation services (such as Cloudflare or AWS Shield) and rate limiting to absorb floods.',
    aliases: ['ddos', 'denial of service', 'distributed denial of service', 'dos attack']
  },
  {
    term: 'ARP Spoofing',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'A trick where a local attacker fools other computers into thinking the attacker is the router, letting them eavesdrop on all local traffic.',
    technicalDefinition: 'A local Layer 2 attack where an attacker sends falsified ARP messages over a LAN to link their MAC address with the IP address of a legitimate default gateway.',
    example: 'An attacker on hotel Wi-Fi hijacking other guests\' connections to inspect passwords.',
    securityRelevance: 'Use Dynamic ARP Inspection (DAI) on managed switches and avoid sensitive work on untrusted open Wi-Fi without a VPN.',
    aliases: ['arp spoofing', 'arp poisoning']
  },
  {
    term: 'DNS Spoofing',
    category: 'NETWORK_SECURITY',
    simpleDefinition: 'When an attacker corrupts DNS records to secretly redirect you to a fake lookalike website even when you typed the correct address.',
    technicalDefinition: 'A form of computer security hacking in which corrupt Domain Name System data is introduced into the DNS resolver\'s cache, causing the resolver to return an incorrect result.',
    example: 'Typing your bank\'s URL, but poisoned DNS sends your browser to a criminal\'s counterfeit login page.',
    securityRelevance: 'Use DNSSEC and secure DNS protocols (like DNS-over-HTTPS or DNS-over-TLS).',
    aliases: ['dns spoofing', 'dns poisoning', 'dns cache poisoning']
  },

  // ==========================================
  // 3. WEB AND APPLICATION SECURITY
  // ==========================================
  {
    term: 'SQL Injection',
    category: 'WEB_SECURITY',
    simpleDefinition: 'When a hacker tricks a website database by typing malicious database commands into a search bar or login form.',
    technicalDefinition: 'A code injection technique in which malicious SQL statements are inserted into entry fields for execution by backend database engines.',
    example: 'Typing \' OR \'1\'=\'1 into a login box to bypass password verification and log in as administrator.',
    securityRelevance: 'Developers must always use parameterized queries and prepared statements to neutralize user inputs.',
    aliases: ['sql injection', 'sqli', 'sql query injection']
  },
  {
    term: 'Cross-Site Scripting (XSS)',
    category: 'WEB_SECURITY',
    simpleDefinition: 'When a hacker sneaks malicious JavaScript into a website so that other visitors\' browsers run it and steal their session cookies.',
    technicalDefinition: 'A vulnerability in web applications that enables attackers to inject client-side scripts into web pages viewed by other users.',
    example: 'Posting a comment with hidden script code that steals the session cookies of anyone reading the comment section.',
    securityRelevance: 'Sanitize and encode all untrusted user data before rendering it in the browser, and enforce Content Security Policy (CSP).',
    aliases: ['xss', 'cross-site scripting', 'stored xss', 'reflected xss']
  },
  {
    term: 'Cross-Site Request Forgery (CSRF)',
    category: 'WEB_SECURITY',
    simpleDefinition: 'Tricking your browser into secretly performing actions on a website where you are currently logged in (like sending money or changing your email).',
    technicalDefinition: 'An attack that forces an authenticated end user to execute unwanted actions on a web application in which they are currently authenticated.',
    example: 'Clicking a malicious link in an email that secretly sends a transfer request to your open bank tab.',
    securityRelevance: 'Web applications must use anti-CSRF tokens and SameSite cookie attributes.',
    aliases: ['csrf', 'cross-site request forgery', 'session riding']
  },
  {
    term: 'Remote Code Execution (RCE)',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A critical vulnerability where a hacker can run whatever computer commands they want on a remote server across the internet.',
    technicalDefinition: 'A high-severity security flaw that allows a threat actor to execute arbitrary code or commands on a target host machine or server over a network.',
    example: 'Sending a crafted web request that instructs the victim server to download and run a reverse shell backdoor.',
    securityRelevance: 'RCE vulnerabilities are rated critical (CVSS 9.0-10.0) and require immediate security patching.',
    aliases: ['rce', 'remote code execution', 'arbitrary code execution']
  },
  {
    term: 'Local File Inclusion (LFI)',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A web flaw that allows an attacker to trick a website into exposing sensitive files stored on its internal server disk.',
    technicalDefinition: 'A vulnerability where a web application includes local files on the server based on unvalidated user input, potentially exposing configuration or system files.',
    example: 'Manipulating a website URL from page=news to page=../../../../etc/passwd to read server passwords.',
    securityRelevance: 'Never concatenate untrusted file path inputs directly; validate against a strict whitelist.',
    aliases: ['lfi', 'local file inclusion']
  },
  {
    term: 'Remote File Inclusion (RFI)',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A web flaw where an attacker makes the target server fetch and run malicious code hosted on an external hacker website.',
    technicalDefinition: 'A vulnerability that allows an attacker to include a remote file, usually through a script on the web server, leading to execution of untrusted external code.',
    example: 'Passing an external URL http://evil.com/shell.php into a vulnerable parameter so the server executes it.',
    securityRelevance: 'Disable remote file inclusion directives in server runtimes (such as allow_url_include in PHP).',
    aliases: ['rfi', 'remote file inclusion']
  },
  {
    term: 'Directory Traversal',
    category: 'WEB_SECURITY',
    simpleDefinition: 'Tricking a web app with "../" sequences to escape the normal public folder and access secret internal server files.',
    technicalDefinition: 'An exploit targeting vulnerabilities in file access functions that enables attackers to navigate outside the intended document root directory using path traversal sequences.',
    example: 'Requesting /download?file=../../windows/system.ini to retrieve sensitive system configurations.',
    securityRelevance: 'Use path sanitization and canonicalization checks before reading files from disk.',
    aliases: ['directory traversal', 'path traversal', 'dot-dot-slash']
  },
  {
    term: 'Authentication',
    category: 'WEB_SECURITY',
    simpleDefinition: 'The process of verifying WHO you are (like typing your username and password or scanning your fingerprint).',
    technicalDefinition: 'The act of verifying the identity of a computer system user or entity based on credentials provided.',
    example: 'Entering your username and password, then completing a 2FA prompt to prove you own the account.',
    securityRelevance: 'Strong authentication prevents unauthorized users from masquerading as legitimate account holders.',
    aliases: ['authentication', 'authn', 'identity verification']
  },
  {
    term: 'Authorization',
    category: 'WEB_SECURITY',
    simpleDefinition: 'The process of checking WHAT you are allowed to do (e.g. checking whether you are a regular user or a system administrator).',
    technicalDefinition: 'The function of specifying access rights/privileges to resources, determining whether an authenticated subject is allowed to perform a requested action.',
    example: 'A regular employee being blocked when attempting to view the company payroll database.',
    securityRelevance: 'Enforce strict role-based or attribute-based authorization checks on all backend endpoints.',
    aliases: ['authorization', 'authz', 'access permissions']
  },
  {
    term: 'Session',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A temporary digital connection between your browser and a website that remembers you are logged in so you do not have to retype your password on every page.',
    technicalDefinition: 'A semi-permanent interactive information exchange state established between a client and server, usually tracked via a unique session identifier.',
    example: 'Browsing through 10 pages on an online shopping site while remaining logged in.',
    securityRelevance: 'Sessions should time out after inactivity and invalidate immediately upon logout.',
    aliases: ['session', 'user session', 'active session']
  },
  {
    term: 'Cookie',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A tiny text file stored in your browser by a website to remember your preferences, cart items, or login session token.',
    technicalDefinition: 'A small piece of data sent from a website and stored on the user\'s computer by the web browser, often containing unique tokens for state management.',
    example: 'A cookie named "session_id" that lets a website recognize you return to your account.',
    securityRelevance: 'Protect sensitive cookies with HttpOnly, Secure, and SameSite=Strict flags to prevent theft via XSS.',
    aliases: ['cookie', 'http cookie', 'session cookie']
  },
  {
    term: 'API',
    category: 'WEB_SECURITY',
    simpleDefinition: 'Application Programming Interface. A messenger that lets two different software applications talk to each other behind the scenes.',
    technicalDefinition: 'A set of subroutine definitions, communication protocols, and tools for building software and enabling programmatic interaction between services.',
    example: 'A mobile weather app requesting temperature data from a weather forecast server.',
    securityRelevance: 'APIs must be protected with authentication tokens, rate limits, and schema validation.',
    aliases: ['api', 'rest api', 'web service']
  },
  {
    term: 'Endpoint',
    category: 'WEB_SECURITY',
    simpleDefinition: 'The specific web address where an API receives requests (like /api/v1/login or /api/v1/threat-intel/analyze).',
    technicalDefinition: 'A remote computing point where an API client interacts with an application service, identified by a URI and supported HTTP methods.',
    example: 'Sending a POST request to https://example.com/api/v1/auth/login to authenticate.',
    securityRelevance: 'Audit all public endpoints to ensure unauthorized visitors cannot access private data.',
    aliases: ['endpoint', 'api endpoint', 'route']
  },
  {
    term: 'Vulnerability',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A flaw, mistake, or weak spot in software or hardware that an attacker could exploit to break into a system.',
    technicalDefinition: 'A weakness in an information system, security procedure, internal control, or implementation that can be exploited by a threat source.',
    example: 'A coding bug in an app that allows users to view other people\'s private medical records.',
    securityRelevance: 'Regularly scan applications for vulnerabilities and apply security patches promptly.',
    aliases: ['vulnerability', 'security flaw', 'bug']
  },
  {
    term: 'Exploit',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A tailored program, script, or sequence of commands specifically built to take advantage of a vulnerability and break into a target.',
    technicalDefinition: 'A piece of software, a chunk of data, or a sequence of commands that takes advantage of a bug or vulnerability to cause unintended behavior on computer software or hardware.',
    example: 'A hacker script that uses a known memory overflow flaw to install malware on an unpatched server.',
    securityRelevance: 'Vulnerabilities with public exploit code in the wild must be prioritized for immediate remediation.',
    aliases: ['exploit', 'exploit code', 'proof of concept exploit']
  },
  {
    term: 'Patch',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A software update released by developers to fix security bugs, repair errors, and close vulnerabilities.',
    technicalDefinition: 'A piece of software designed to update a computer program or its supporting data to fix or improve it, including fixing security vulnerabilities.',
    example: 'Microsoft Patch Tuesday updates fixing discovered security vulnerabilities in Windows.',
    securityRelevance: 'Enable automatic updates on your devices so security patches install as soon as they are available.',
    aliases: ['patch', 'security update', 'hotfix']
  },
  {
    term: 'Zero-day Vulnerability',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A newly discovered software security flaw that the vendor doesn\'t know about yet (or hasn\'t fixed), giving the vendor zero days to prepare.',
    technicalDefinition: 'A computer-software vulnerability previously unknown to those who should be interested in its mitigation (including the vendor of the target software) with no patch available.',
    example: 'A hidden bug in an operating system exploited by attackers before the developer has created an update.',
    securityRelevance: 'Use behavioral monitoring and defense-in-depth to mitigate attacks when formal patches do not yet exist.',
    aliases: ['zero-day', '0-day', 'zero day vulnerability', 'zeroday']
  },
  {
    term: 'Input Validation',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A security rule in an app that checks user input (like names or emails) to make sure it contains only valid, harmless characters.',
    technicalDefinition: 'The proper testing of any input supplied by a user or application to ensure it conforms to format, length, and content specifications before processing.',
    example: 'Rejecting a phone number input if it contains letters or HTML script tags.',
    securityRelevance: 'Input validation is the first line of defense against injection attacks like SQLi and XSS.',
    aliases: ['input validation', 'data sanitization', 'schema validation']
  },
  {
    term: 'Rate Limiting',
    category: 'WEB_SECURITY',
    simpleDefinition: 'A rule that caps how many times someone can try an action in a minute (like limiting login attempts to stop hackers from guessing passwords).',
    technicalDefinition: 'A defensive network and API control that restricts the frequency of requests a client can make to a server within a specified timeframe.',
    example: 'Temporarily locking login attempts after 5 incorrect password tries from the same IP.',
    securityRelevance: 'Stops automated credential stuffing, brute-force attacks, and API denial-of-service.',
    aliases: ['rate limiting', 'rate limit', 'request throttling']
  },

  // ==========================================
  // 4. AUTHENTICATION AND ACCOUNT SECURITY
  // ==========================================
  {
    term: 'Password',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A secret sequence of characters you use to verify your identity and unlock your online accounts.',
    technicalDefinition: 'A secret credential used for user authentication to prove identity or approve access to a resource.',
    example: 'A strong password like "T!g3r#Moon89@Sky".',
    securityRelevance: 'Avoid short, common words and never reuse passwords across multiple sites.',
    aliases: ['password', 'passcode']
  },
  {
    term: 'Passphrase',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A long sequence of several random words (like "purple elephant dances nightly") that is much easier to remember and harder to crack than a short password.',
    technicalDefinition: 'A sequence of words or other text used to control access to a computer system, offering higher entropy and length compared to typical passwords.',
    example: '"correct-horse-battery-staple"',
    securityRelevance: 'Passphrases are resistant to dictionary and brute-force attacks while being easier for humans to recall.',
    aliases: ['passphrase', 'long password', 'multi-word password']
  },
  {
    term: 'Password Hashing',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A one-way mathematical transformation that scrambles your password into an irreversible string of characters before saving it in a database.',
    technicalDefinition: 'A cryptographic one-way function that produces a fixed-size hash output from a plaintext password, designed to prevent recovery of the original input.',
    example: 'Saving "$2a$12$e8Y..." in the database instead of the actual plaintext word.',
    securityRelevance: 'If a database is leaked, hashed passwords cannot be read directly as plaintext.',
    aliases: ['password hashing', 'password hash', 'bcrypt', 'argon2']
  },
  {
    term: 'Salting',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'Adding unique random characters to every password before hashing it so that two users with the same password end up with completely different hashes.',
    technicalDefinition: 'The addition of unique random data (a salt) to the input of a cryptographic hash function, defeating rainbow table and precomputed hash lookup attacks.',
    example: 'Adding a unique 16-byte random string to "SecretPass" before hashing.',
    securityRelevance: 'Ensures identical passwords look completely different and requires attackers to crack each hash individually.',
    aliases: ['salting', 'cryptographic salt', 'salted hash']
  },
  {
    term: 'Multi-Factor Authentication (MFA)',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A security check requiring two or more different proofs that you are really you (e.g. something you know, something you have, or something you are).',
    technicalDefinition: 'An electronic authentication method in which a user is granted access to a website or application only after successfully presenting two or more pieces of evidence.',
    example: 'Entering your password on a computer, then approving a prompt on your phone.',
    securityRelevance: 'Stops over 99% of automated account takeover attempts even if a hacker stole your password.',
    aliases: ['mfa', 'multi-factor authentication', 'multifactor']
  },
  {
    term: 'Two-Factor Authentication (2FA)',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A specific type of MFA that requires exactly two verification steps to log in (like your password plus a 6-digit code on your phone).',
    technicalDefinition: 'A subset of multi-factor authentication requiring exactly two distinct factors for identity verification.',
    example: 'Logging into Gmail with your password and a 6-digit Google Authenticator code.',
    securityRelevance: 'Crucial for email and banking accounts to prevent unauthorized access from leaked credentials.',
    aliases: ['2fa', 'two-factor authentication', 'two step verification']
  },
  {
    term: 'One-Time Password (OTP)',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A temporary code (often 6 digits) valid for only a few minutes or a single login session.',
    technicalDefinition: 'A password that is valid for only one login session or transaction on a computer system or other digital device (e.g. TOTP / HOTP).',
    example: 'Receiving a code "849201" via SMS or an authenticator app that expires in 30 seconds.',
    securityRelevance: 'Authenticator app codes (TOTP) are more secure than SMS codes, which can be intercepted via SIM swapping.',
    aliases: ['otp', 'one-time password', 'verification code', 'totp']
  },
  {
    term: 'Passkey',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'A modern, passwordless login method that uses your device\'s fingerprint, facial recognition, or screen lock to sign in safely.',
    technicalDefinition: 'A digital credential bound to a cryptographic key pair based on the FIDO2/WebAuthn standard, eliminating shared secrets like passwords.',
    example: 'Signing into an account using Touch ID or Windows Hello without typing any password.',
    securityRelevance: 'Passkeys are immune to phishing because your browser will only negotiate keys with the authentic website domain.',
    aliases: ['passkey', 'fido2', 'webauthn', 'passwordless']
  },
  {
    term: 'Brute-force Attack',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'An automated guessing game where an attacker tries millions of combinations until finding the correct password.',
    technicalDefinition: 'A cryptographic or authentication trial-and-error attack that attempts all possible combinations of passwords or keys until the correct one is discovered.',
    example: 'A hacker bot trying 10,000 common passwords every second against a server login form.',
    securityRelevance: 'Prevent brute-force attacks by using strong passphrases, account lockout, and rate limiting.',
    aliases: ['brute-force', 'brute force', 'brute force attack']
  },
  {
    term: 'Credential Stuffing',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'When attackers take usernames and passwords stolen from one website leak and automatically test them on hundreds of other popular websites.',
    technicalDefinition: 'The automated injection of breached username/password pairs into website login forms to fraudulently gain access to accounts where users reused credentials.',
    example: 'Using a password leaked from an old forum breach to break into the victim\'s Netflix or banking account.',
    securityRelevance: 'Never reuse passwords; use a password manager so every website has a unique secret.',
    aliases: ['credential stuffing', 'breached credential replay']
  },
  {
    term: 'Password Spraying',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'When an attacker tries one very common password (like "Winter2024!") against thousands of different usernames to avoid locking any single account.',
    technicalDefinition: 'An authentication attack that tests a small set of commonly used passwords against a large number of user accounts to circumvent lockout thresholds.',
    example: 'Testing "Summer2025!" against every employee email in a company directory.',
    securityRelevance: 'Enforce strong password policies that reject common seasonal phrases and enable MFA.',
    aliases: ['password spraying', 'password spray']
  },
  {
    term: 'Session Hijacking',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'When a hacker steals your active login cookie and pretends to be you, bypassing your password and 2FA completely.',
    technicalDefinition: 'The exploitation of a valid computer session to gain unauthorized access to information or services in a computer system by stealing the session token.',
    example: 'An attacker grabbing your browser session cookie via malicious malware (infostealer) and logging into your email without needing your password.',
    securityRelevance: 'Protect against infostealers, log out when on shared computers, and enforce device-bound session tokens.',
    aliases: ['session hijacking', 'cookie theft', 'sidejacking']
  },
  {
    term: 'Account Takeover',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'When a cybercriminal gains complete control of your account, locks you out, and changes the contact email and password.',
    technicalDefinition: 'A form of identity theft where a malicious actor successfully assumes unauthorized control over an online account belonging to a legitimate user.',
    example: 'A hacker logging into your social media account, changing the recovery phone, and messaging your friends for money.',
    securityRelevance: 'Enable multi-factor authentication and monitor login notification alerts.',
    aliases: ['account takeover', 'ato', 'hacked account']
  },
  {
    term: 'Access Control',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'The security rules deciding who is allowed to enter a system or view specific files.',
    technicalDefinition: 'A selective restriction of access to a place or other resource, consisting of authorization, identification, and authentication mechanisms.',
    example: 'Only HR personnel being granted permission to open employee personnel records.',
    securityRelevance: 'Improper access control is a leading cause of massive data leaks.',
    aliases: ['access control', 'acl', 'permissions control']
  },
  {
    term: 'Privilege Escalation',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'When a regular user or malware exploits a bug to secretly give themselves high-level "Administrator" or "Root" control.',
    technicalDefinition: 'The act of exploiting a bug, design flaw, or configuration oversight in an operating system or software application to gain elevated access to resources normally protected.',
    example: 'A regular office worker computer account gaining full domain administrator rights via an unpatched Windows exploit.',
    securityRelevance: 'Regularly patch systems and enforce least-privilege configurations.',
    aliases: ['privilege escalation', 'privesc', 'elevation of privilege']
  },
  {
    term: 'Least Privilege',
    category: 'ACCOUNT_SECURITY',
    simpleDefinition: 'The security rule that every person and program should only have the bare minimum permissions needed to do their specific job, and nothing more.',
    technicalDefinition: 'The principle that an information system subject should be allocated only the privileges necessary to complete its assigned responsibilities.',
    example: 'Running daily tasks as a standard Windows user rather than full Administrator.',
    securityRelevance: 'Reduces the blast radius if an account or application is compromised.',
    aliases: ['least privilege', 'principle of least privilege', 'polp']
  },

  // ==========================================
  // 5. SOCIAL ENGINEERING
  // ==========================================
  {
    term: 'Phishing',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'Deceptive emails, texts, or websites designed to trick you into revealing passwords, credit cards, or confidential information.',
    technicalDefinition: 'A social engineering technique involving deceptive communications designed to obtain sensitive information or induce unsafe actions by impersonating a trustworthy entity.',
    example: 'An email claiming your Netflix subscription is suspended, asking you to click a link and re-enter your credit card.',
    securityRelevance: 'Inspect sender email addresses carefully and never click links in unexpected urgency messages.',
    aliases: ['phishing', 'phishing email', 'fake email', 'phish']
  },
  {
    term: 'Spear Phishing',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'A customized, targeted phishing attack directed at one specific person or company, using personal details to seem convincing.',
    technicalDefinition: 'An email or electronic communications scam targeted towards a specific individual, organization, or business using tailored intelligence.',
    example: 'An email specifically mentioning your manager\'s name and asking you to review an attached "quarterly budget.pdf".',
    securityRelevance: 'Verify unusual financial or sensitive requests through an independent channel (like a phone call).',
    aliases: ['spear phishing', 'spear phish', 'targeted phishing']
  },
  {
    term: 'Whaling',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'A high-stakes spear phishing attack specifically targeting company executives, CEOs, or board members.',
    technicalDefinition: 'A specific type of spear phishing attack that targets high-profile employees, such as the CEO, CFO, or board members, to steal sensitive corporate data or authorize large wire transfers.',
    example: 'An urgent fake legal subpoena emailed directly to a corporate Chief Financial Officer.',
    securityRelevance: 'Implement multi-person authorization controls for all substantial wire transfers and sensitive data access.',
    aliases: ['whaling', 'executive phishing', 'ceo fraud']
  },
  {
    term: 'Smishing',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'Phishing carried out via SMS text messages on your mobile phone.',
    technicalDefinition: 'SMS phishing; the practice of sending fraudulent text messages purporting to be from reputable companies to induce individuals to reveal personal information.',
    example: 'A text message claiming: "USPS: Your package cannot be delivered until you update your address at link..."',
    securityRelevance: 'Never click links in unsolicited delivery or bank SMS messages; go to the official app or website directly.',
    aliases: ['smishing', 'sms phishing', 'fake text message']
  },
  {
    term: 'Vishing',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'Phishing carried out over voice phone calls, where criminals pretend to be bank agents or tech support.',
    technicalDefinition: 'Voice phishing; the fraudulent practice of making phone calls or leaving voice messages purporting to be from reputable companies to trick victims into revealing sensitive data.',
    example: 'A caller claiming your bank account has fraudulent charges and asking you to read back your 2FA code.',
    securityRelevance: 'Hang up and call the official customer service number printed on the back of your bank card.',
    aliases: ['vishing', 'voice phishing', 'phone scam']
  },
  {
    term: 'Spoofing',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'Faking an email address, caller ID, or website URL so that it appears to come from someone you know or trust.',
    technicalDefinition: 'The act of disguising a communication from an unknown source as being from a known, trusted source by forging header or transmission metadata.',
    example: 'An email displaying the sender name "support@apple.com" when it was actually sent from a scam server.',
    securityRelevance: 'Modern email security records (SPF, DKIM, DMARC) help mail providers detect and block forged senders.',
    aliases: ['spoofing', 'email spoofing', 'caller id spoofing']
  },
  {
    term: 'Impersonation',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'Pretending to be someone else (like an IT support technician or police officer) to manipulate someone into helping you break rules.',
    technicalDefinition: 'A social engineering tactic where an attacker pretends to have a specific identity or role to gain trust and access to restricted systems or data.',
    example: 'Someone calling claiming to be from your company\'s IT help desk asking you to give them remote control of your computer.',
    securityRelevance: 'Always verify identity through official organizational channels before granting remote access.',
    aliases: ['impersonation', 'pretexting', 'identity deception']
  },
  {
    term: 'Social Engineering',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'The psychological manipulation of people into performing actions or divulging confidential information rather than hacking computer code.',
    technicalDefinition: 'The use of deception to manipulate individuals into divulging confidential or personal information that may be used for fraudulent purposes.',
    example: 'A scammer creating artificial urgency ("act within 15 minutes or your account will be deleted!") to make you panic and click.',
    securityRelevance: 'Human awareness and healthy skepticism are essential defenses against social engineering.',
    aliases: ['social engineering', 'human hacking', 'manipulation scam']
  },
  {
    term: 'Malicious Attachment',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'A file attached to an email (like a fake PDF or ZIP file) that infects your computer with malware when opened.',
    technicalDefinition: 'An email file attachment containing weaponized code, macros, or executables designed to compromise the recipient\'s workstation.',
    example: 'An email attachment titled "Unpaid_Invoice_2024.pdf.exe" that infects the computer when clicked.',
    securityRelevance: 'Be suspicious of email attachments from unknown senders, and disable automatic macro execution in Office.',
    aliases: ['malicious attachment', 'infected attachment', 'bad attachment']
  },
  {
    term: 'Suspicious URL',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'A web link that looks slightly off, uses misleading spellings, or points to a dangerous website.',
    technicalDefinition: 'A Uniform Resource Locator containing deceptive indicators such as typosquatting, suspicious top-level domains, or obfuscated redirects leading to malicious payloads.',
    example: 'A link pointing to "paypal-security-verify.com" instead of the real "paypal.com".',
    securityRelevance: 'Hover over links to see the real destination URL before clicking.',
    aliases: ['suspicious url', 'phishing link', 'fake link', 'malicious link']
  },
  {
    term: 'Typosquatting',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'Registering misspelled versions of famous website names (like "goolge.com") to trick people who make a typo.',
    technicalDefinition: 'A form of cyber-squatting targeting internet users who incorrectly type a website address into their browser.',
    example: 'A scammer owning "amzon.com" and hosting phishing pages for people who miss the letter "a".',
    securityRelevance: 'Bookmark important websites or search for them rather than typing long URLs manually.',
    aliases: ['typosquatting', 'url hijacking', 'misspelled domain']
  },
  {
    term: 'Business Email Compromise (BEC)',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'When a criminal hacks into a legitimate company email and uses it to fool partners or accountants into paying fraudulent invoices.',
    technicalDefinition: 'A targeted cybercrime where an attacker accesses a legitimate corporate email account to conduct unauthorized wire transfers or divert payment streams.',
    example: 'A hacker reading vendor emails and sending a fake invoice asking for payment to be sent to a new bank account.',
    securityRelevance: 'Establish out-of-band verbal phone confirmation for any changes to vendor bank account numbers.',
    aliases: ['bec', 'business email compromise', 'ceo fraud invoice']
  },
  {
    term: 'Identity Theft',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'When someone steals your personal details (like your Social Security number or date of birth) to open bank accounts or take loans in your name.',
    technicalDefinition: 'The deliberate use of someone else\'s identity, usually as a method to gain financial advantage or obtain credit and other benefits in the other person\'s name.',
    example: 'A criminal using leaked credit report information to take out a credit card in your name.',
    securityRelevance: 'Freeze your credit files with major bureaus and monitor bank statements regularly.',
    aliases: ['identity theft', 'stolen identity', 'identity fraud']
  },
  {
    term: 'Data Leakage',
    category: 'SOCIAL_ENGINEERING',
    simpleDefinition: 'The unauthorized transmission or accidental release of sensitive data from inside an organization to the outside world.',
    technicalDefinition: 'The unauthorized transfer of classified or sensitive information from a computer or datacenter to the outside world, whether intentional or accidental.',
    example: 'An employee accidentally uploading a customer spreadsheet to a public cloud storage folder.',
    securityRelevance: 'Use Data Loss Prevention (DLP) tools and restrict public sharing permissions.',
    aliases: ['data leakage', 'data leak', 'dlp']
  },

  // ==========================================
  // 6. SYSTEM AND OPERATING SYSTEM SECURITY
  // ==========================================
  {
    term: 'Process',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A program or application currently running in your computer\'s memory (visible in Task Manager).',
    technicalDefinition: 'An instance of a computer program that is being executed by one or many threads in an operating system.',
    example: 'chrome.exe running in Task Manager.',
    securityRelevance: 'Unfamiliar processes consuming high CPU or network bandwidth should be investigated.',
    aliases: ['process', 'running process', 'task manager process']
  },
  {
    term: 'Thread',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A small sub-task within a running process that allows an application to do multiple things simultaneously.',
    technicalDefinition: 'The smallest sequence of programmed instructions that can be managed independently by an operating system scheduler.',
    example: 'A web browser process using one thread for audio playback while another renders the webpage layout.',
    securityRelevance: 'Attackers use process hollowing and thread injection to hide malicious code inside legitimate software.',
    aliases: ['thread', 'process thread']
  },
  {
    term: 'Service',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A background program that starts automatically when your computer turns on and runs without needing a user interface.',
    technicalDefinition: 'A computer program that operates in the background without user intervention, managed by the OS service control manager (systemd or Windows Services).',
    example: 'The Windows Update service checking for updates in the background.',
    securityRelevance: 'Malware often creates rogue services to ensure it restarts whenever your computer reboots.',
    aliases: ['service', 'windows service', 'background service', 'daemon']
  },
  {
    term: 'Registry',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A master settings database in Windows that stores configuration options for the operating system, hardware, and installed applications.',
    technicalDefinition: 'A hierarchical database that stores low-level settings for the Microsoft Windows operating system and for applications that opt to use the registry.',
    example: 'The Run keys in the registry that dictate which programs start up automatically at login.',
    securityRelevance: 'Malware frequently modifies registry "Run" keys to gain persistence.',
    aliases: ['registry', 'windows registry', 'regedit']
  },
  {
    term: 'System Log',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'An automatic electronic diary kept by your operating system that records important events, crashes, logins, and errors.',
    technicalDefinition: 'A record of an operating system\'s events, audit trails, hardware changes, and errors maintained by system logging daemons or services.',
    example: 'A log entry recording that an administrator logged in at 10:14 AM.',
    securityRelevance: 'Logs are vital for forensic analysis to understand what happened during an incident.',
    aliases: ['system log', 'syslog', 'audit log']
  },
  {
    term: 'Event Viewer',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A built-in Windows utility that lets you inspect detailed technical logs and error reports about what is happening on your PC.',
    technicalDefinition: 'A component of Microsoft\'s Windows NT operating system that lets administrators view event logs on a local or remote machine.',
    example: 'Opening Event Viewer to check Event ID 4625 (Failed Logon Attempt).',
    securityRelevance: 'Helps diagnose system problems and detect unauthorized login attempts.',
    aliases: ['event viewer', 'windows event log', 'event id']
  },
  {
    term: 'Kernel',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'The deepest core of your operating system that has absolute control over everything happening between software and physical hardware.',
    technicalDefinition: 'The core computer program at the heart of an operating system, having complete control over everything in the system and mediating hardware interactions in Ring 0.',
    example: 'The Windows or Linux kernel allocating RAM memory to running applications.',
    securityRelevance: 'Kernel-level vulnerabilities or rootkits are especially dangerous because they bypass normal OS security boundaries.',
    aliases: ['kernel', 'ring 0', 'kernel mode']
  },
  {
    term: 'Administrator Privilege',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'The highest permission level on a Windows PC, allowing a user or program to install software, modify system files, and alter security settings.',
    technicalDefinition: 'Elevated permissions on a computer system granting full access to configure settings, install drivers, and modify core OS files.',
    example: 'Clicking "Run as administrator" to install a major system update.',
    securityRelevance: 'Running everyday tasks as an administrator increases your risk, because any malware you open gains that same full control.',
    aliases: ['administrator privilege', 'admin rights', 'elevated permissions']
  },
  {
    term: 'Root Privilege',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'The supreme administrator account on Linux, Unix, and Mac computers, with unlimited power over the entire machine.',
    technicalDefinition: 'The superuser account on Unix-like operating systems with user ID (UID) 0, possessing unrestricted access to all commands and files.',
    example: 'Typing "sudo" in a terminal to run a command with root privileges.',
    securityRelevance: 'Never log in directly as root for routine tasks; use sudo to audit elevated actions.',
    aliases: ['root privilege', 'root', 'superuser', 'sudo']
  },
  {
    term: 'User Account Control (UAC)',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'The Windows security prompt that dims your screen and asks: "Do you want to allow this app to make changes to your device?"',
    technicalDefinition: 'A Windows security infrastructure that limits application software to standard user privileges until an administrator authorizes an elevation.',
    example: 'The prompt asking for permission before an installer can make changes to your hard drive.',
    securityRelevance: 'If a UAC prompt pops up when you weren\'t installing or updating anything, click NO immediately.',
    aliases: ['uac', 'user account control', 'elevation prompt']
  },
  {
    term: 'Sandbox',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'An isolated virtual playpen where a program can run safely without being able to touch or harm your actual files or operating system.',
    technicalDefinition: 'A security mechanism for separating running programs, usually used to execute untested or untrusted code from unverified third parties, suppliers, users or websites.',
    example: 'Opening a suspicious email attachment inside Windows Sandbox so your real computer remains completely safe.',
    securityRelevance: 'Modern web browsers sandbox individual web tabs to prevent web bugs from accessing local hard drives.',
    aliases: ['sandbox', 'isolated environment', 'virtual sandbox']
  },
  {
    term: 'Secure Boot',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A hardware security standard that stops malicious software (like rootkits) from loading when your computer first turns on.',
    technicalDefinition: 'A security standard developed by PC industry members to help make sure that a device boots using only software that is trusted by the Original Equipment Manufacturer (OEM).',
    example: 'UEFI blocking an unauthorized modified operating system bootloader.',
    securityRelevance: 'Protects the system against bootkits and pre-boot malware.',
    aliases: ['secure boot', 'uefi secure boot']
  },
  {
    term: 'Disk Encryption',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'Scrambling your entire computer hard drive with encryption so that if someone steals your laptop, they cannot read any of your personal files without your password.',
    technicalDefinition: 'A technology that protects the confidentiality of data stored on secondary storage by converting it into unreadable cipher text at the physical sector level.',
    example: 'BitLocker in Windows or FileVault on Mac keeping your data safe if your laptop is lost.',
    securityRelevance: 'Essential for laptops and mobile devices to protect personal data from physical theft.',
    aliases: ['disk encryption', 'full disk encryption', 'bitlocker', 'filevault']
  },
  {
    term: 'Endpoint Protection',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'Security software installed directly on laptops, desktops, and mobile devices to safeguard them from malware, exploits, and intrusions.',
    technicalDefinition: 'An approach to network protection that requires endpoint devices to comply with certain criteria before they are granted access to network resources, combining antivirus, firewall, and behavioral controls.',
    example: 'An all-in-one security suite guarding a company workstation.',
    securityRelevance: 'Endpoints are the primary entry point for modern ransomware and phishing campaigns.',
    aliases: ['endpoint protection', 'endpoint security', 'epp']
  },
  {
    term: 'Antivirus',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'A software program designed to prevent, search for, detect, and remove malicious software from your computer.',
    technicalDefinition: 'A computer program used to prevent, detect, and remove malware utilizing signature matching, heuristics, and behavioral telemetry.',
    example: 'Windows Defender actively protecting your PC in real-time.',
    securityRelevance: 'Keep your antivirus enabled and ensure definitions update automatically.',
    aliases: ['antivirus', 'av', 'windows defender']
  },
  {
    term: 'Endpoint Detection and Response (EDR)',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'An advanced enterprise security tool that constantly records device activity, flags suspicious behavior, and lets security analysts investigate and isolate threats.',
    technicalDefinition: 'An integrated endpoint security solution that combines real-time continuous monitoring and collection of endpoint data with rules-based automated response and analysis capabilities.',
    example: 'An EDR alerting security teams to an unusual process injection and automatically isolating the machine from the corporate network.',
    securityRelevance: 'Provides deep visibility needed to hunt and contain advanced persistent threats (APTs).',
    aliases: ['edr', 'endpoint detection and response', 'xdr']
  },
  {
    term: 'File Integrity',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'Ensuring that important computer files have not been changed, corrupted, or tampered with by malware or unauthorized users.',
    technicalDefinition: 'An internal control or process that performs the act of validating the integrity of operating system and application software files using cryptographic checksum verification (FIM).',
    example: 'A security tool alerting you that an essential Windows system file has had its digital signature modified.',
    securityRelevance: 'Helps detect when malware has altered or replaced legitimate operating system binaries.',
    aliases: ['file integrity', 'file integrity monitoring', 'fim']
  },
  {
    term: 'System Permissions',
    category: 'SYSTEM_SECURITY',
    simpleDefinition: 'The rules defining which users and apps are allowed to read, modify, or delete specific files and folders on your computer.',
    technicalDefinition: 'Access rights granted to specific users or system processes in file system ACLs (e.g. read, write, execute permissions).',
    example: 'Marking a sensitive document as "Read-Only" so others cannot edit or overwrite it.',
    securityRelevance: 'Restricting write permissions on system directories prevents malware from dropping harmful files into startup folders.',
    aliases: ['system permissions', 'file permissions', 'acls']
  },

  // ==========================================
  // 7. CRYPTOGRAPHY AND PRIVACY
  // ==========================================
  {
    term: 'Encryption',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'The process of scrambling readable text into secret gibberish that only someone with the correct secret key can unscramble and read.',
    technicalDefinition: 'The process of encoding information using mathematical algorithms such that only authorized parties with the appropriate cryptographic key can decipher it.',
    example: 'Scrambling the message "Meet at noon" into "8x9#Lk!2" so eavesdroppers cannot understand it.',
    securityRelevance: 'Protects the confidentiality of data both stored on disk and moving across the internet.',
    aliases: ['encryption', 'encrypt', 'cipher']
  },
  {
    term: 'Decryption',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Using the secret key to unscramble encrypted gibberish back into original, readable text.',
    technicalDefinition: 'The conversion of encrypted ciphertext back into its original plaintext format using a cryptographic key.',
    example: 'Your messaging app using your private key to turn incoming scrambled messages back into readable chat text.',
    securityRelevance: 'Without the correct decryption key, modern strong encryption cannot practically be reversed.',
    aliases: ['decryption', 'decrypt']
  },
  {
    term: 'Symmetric Encryption',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Encryption that uses the EXACT SAME secret key to both lock (encrypt) and unlock (decrypt) the information (like a physical padlock and key).',
    technicalDefinition: 'A form of cryptosystem in which encryption and decryption are performed using the exact same secret key (e.g. AES-256).',
    example: 'AES-256 encrypting your hard drive using your secret master password.',
    securityRelevance: 'Extremely fast and secure for large volumes of data, but the secret key must be shared securely beforehand.',
    aliases: ['symmetric encryption', 'aes', 'shared secret encryption']
  },
  {
    term: 'Asymmetric Encryption',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Encryption that uses a pair of keys: a PUBLIC key that anyone can use to lock messages, and a PRIVATE key that only you have to unlock them.',
    technicalDefinition: 'Public-key cryptography; a cryptographic system that uses pairs of keys: public keys which may be disseminated widely, and private keys which are known only to the owner (e.g. RSA, ECC).',
    example: 'Someone using your public key to encrypt a secret message that only your private key can decrypt.',
    securityRelevance: 'Powers HTTPS and digital signatures, solving the problem of sharing secret keys across untrusted networks.',
    aliases: ['asymmetric encryption', 'public key cryptography', 'rsa', 'ecc']
  },
  {
    term: 'Public Key',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'The key in an asymmetric key pair that you can share openly with the entire world so people can send you encrypted data.',
    technicalDefinition: 'A publicly known cryptographic key used in asymmetric cryptosystems to encrypt data intended for the holder of the paired private key or verify signatures.',
    example: 'Sharing your public PGP key so friends can send you encrypted emails.',
    securityRelevance: 'Safe to share publicly; it cannot be used by attackers to decrypt messages.',
    aliases: ['public key']
  },
  {
    term: 'Private Key',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'The secret half of your key pair that you must NEVER share with anyone, used to decrypt messages and sign documents.',
    technicalDefinition: 'The confidential key in an asymmetric key pair, kept secret by the owner and used to decrypt messages encrypted with the corresponding public key or generate digital signatures.',
    example: 'The private key stored safely on your laptop that decrypts your incoming secure messages.',
    securityRelevance: 'If your private key is leaked or stolen, your identity and encrypted communications are compromised.',
    aliases: ['private key', 'secret key']
  },
  {
    term: 'Digital Signature',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'A digital stamp of authenticity verifying that a message or file genuinely came from the sender and hasn\'t been tampered with.',
    technicalDefinition: 'A mathematical scheme for demonstrating the authenticity of digital messages or documents, providing authentication, non-repudiation, and integrity.',
    example: 'Windows checking a software update\'s digital signature before allowing it to run.',
    securityRelevance: 'Ensures downloaded software has not been infected or altered by third parties.',
    aliases: ['digital signature', 'code signing', 'signed file']
  },
  {
    term: 'Hashing',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'A one-way digital fingerprint of a file or text. Even changing one tiny letter produces a completely different fingerprint.',
    technicalDefinition: 'The transformation of a string of characters or file data into a fixed-length value or key (hash) using a non-reversible mathematical algorithm (e.g. SHA-256).',
    example: 'Checking the SHA-256 hash of a downloaded installer to verify it wasn\'t tampered with.',
    securityRelevance: 'Hashing guarantees file integrity and allows secure verification without storing plaintext data.',
    aliases: ['hashing', 'hash', 'sha256', 'md5', 'checksum']
  },
  {
    term: 'Certificate',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'A digital passport issued to websites that proves their real identity to your browser and enables secure HTTPS encryption.',
    technicalDefinition: 'An electronic document used to prove the ownership of a public key, containing information about the key, owner identity, and digital signature of an issuer (X.509).',
    example: 'Your browser checking the TLS certificate on "amazon.com" before showing the secure green padlock.',
    securityRelevance: 'If your browser warns "Your connection is not private / Invalid Certificate", do not bypass it on sensitive sites.',
    aliases: ['certificate', 'ssl certificate', 'tls certificate', 'x509']
  },
  {
    term: 'Certificate Authority (CA)',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'A trusted global organization (like Let\'s Encrypt or DigiCert) that verifies website owners and issues official digital certificates.',
    technicalDefinition: 'An entity that issues digital certificates, certifying the ownership of a public key by the named subject of the certificate.',
    example: 'Let\'s Encrypt validating domain control and issuing a free TLS certificate for a website.',
    securityRelevance: 'Operating systems maintain a root certificate store; untrusted CAs can enable man-in-the-middle attacks.',
    aliases: ['certificate authority', 'ca', 'root ca']
  },
  {
    term: 'Data Confidentiality',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Ensuring that private data is readable only by authorized people and kept hidden from everyone else.',
    technicalDefinition: 'The property that information is not made available or disclosed to unauthorized individuals, entities, or processes (the "C" in the CIA Triad).',
    example: 'Using encryption so hospital patient records cannot be viewed by unauthorized staff.',
    securityRelevance: 'Enforced via encryption, access controls, and strict authentication.',
    aliases: ['data confidentiality', 'confidentiality', 'cia triad confidentiality']
  },
  {
    term: 'Data Integrity',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Making sure information has not been secretly modified, erased, or tampered with by an attacker (the "I" in the CIA Triad).',
    technicalDefinition: 'The maintenance of, and the assurance of the accuracy and consistency of, data over its entire life-cycle (the "I" in the CIA Triad).',
    example: 'Using cryptographic checksums to verify a financial ledger hasn\'t had amounts altered.',
    securityRelevance: 'Enforced using cryptographic hashes, digital signatures, and audit trails.',
    aliases: ['data integrity', 'integrity', 'cia triad integrity']
  },
  {
    term: 'Data Availability',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Guaranteeing that systems and information are accessible and working whenever authorized users need them (the "A" in the CIA Triad).',
    technicalDefinition: 'The assurance that systems and data are accessible and usable upon demand by an authorized entity (the "A" in the CIA Triad).',
    example: 'Having backup servers and power supplies so a hospital\'s emergency systems never go offline.',
    securityRelevance: 'Defended via redundancy, backups, and DDoS mitigation.',
    aliases: ['data availability', 'availability', 'cia triad availability']
  },
  {
    term: 'Personal Identifiable Information (PII)',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Any information that can be used on its own or with other details to identify, contact, or locate a specific person (like your name, address, or Social Security number).',
    technicalDefinition: 'Information that can be used to distinguish or trace an individual\'s identity, such as name, social security number, biometric records, or phone numbers.',
    example: 'Your full legal name paired with your birth date and passport number.',
    securityRelevance: 'PII must be encrypted and protected to comply with privacy laws like GDPR and HIPAA.',
    aliases: ['pii', 'personally identifiable information', 'personal data']
  },
  {
    term: 'Data Breach',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'A security incident where confidential, sensitive, or protected data is viewed, stolen, or copied by an unauthorized person.',
    technicalDefinition: 'A confirmed incident in which sensitive, confidential, or otherwise protected data has been accessed and/or disclosed in an unauthorized manner.',
    example: 'A retailer announcing that customer passwords and credit card numbers were stolen by hackers.',
    securityRelevance: 'Check breach notification sites (like HaveIBeenPwned) to see if your accounts were involved in leaks.',
    aliases: ['data breach', 'breach', 'security breach', 'data leak']
  },
  {
    term: 'Data Exfiltration',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'The unauthorized copying or transfer of sensitive data from inside a computer or network to an outside attacker\'s server.',
    technicalDefinition: 'The unauthorized removal or theft of data from a computer or network, often executed via encrypted outbound command-and-control channels.',
    example: 'Malware quietly uploading gigabytes of private photos and corporate spreadsheets to a remote server.',
    securityRelevance: 'Monitored through outbound firewall rules and network egress traffic inspection.',
    aliases: ['data exfiltration', 'data theft', 'data egress']
  },
  {
    term: 'Anonymization',
    category: 'CRYPTOGRAPHY',
    simpleDefinition: 'Removing or scrubbing personal details from a dataset so the records can no longer be traced back to any specific individual.',
    technicalDefinition: 'An information sanitization process whose intent is privacy protection, irreversibly severing the connection between data and the subject.',
    example: 'Publishing general survey statistics after removing all names, addresses, and IP numbers.',
    securityRelevance: 'Helps organizations conduct research or train ML models without violating individual privacy rights.',
    aliases: ['anonymization', 'data de-identification', 'pseudonymization']
  },

  // ==========================================
  // 8. SECURITY MONITORING AND INCIDENT RESPONSE
  // ==========================================
  {
    term: 'Security Alert',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'A notification generated by security software warning that something abnormal, suspicious, or risky just occurred.',
    technicalDefinition: 'A notification generated by a security monitoring system indicating that a specific rule, threshold, or signature has been triggered.',
    example: 'Windows Defender alerting: "Trojan:Win32/Wacatac detected in Downloads folder."',
    securityRelevance: 'Investigate alerts promptly to confirm whether action is required or if it is a false alarm.',
    aliases: ['security alert', 'alert', 'warning notification']
  },
  {
    term: 'Security Event',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Any observable change or occurrence within a computer system or network (like a user logging in or a firewall blocking a port scan).',
    technicalDefinition: 'Any observable occurrence in a network or system, ranging from routine operations (successful logon) to suspicious actions.',
    example: 'An entry in the security log showing a user successfully logged in at 9:00 AM.',
    securityRelevance: 'Security events are the foundational data points used by monitoring tools to detect intrusions.',
    aliases: ['security event', 'event', 'system event']
  },
  {
    term: 'Incident',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'A confirmed security event that actually compromises or threatens the security, privacy, or normal operation of a system.',
    technicalDefinition: 'An occurrence that actually or potentially jeopardizes the confidentiality, integrity, or availability of an information system or the information it processes.',
    example: 'A confirmed ransomware infection encrypting accounting files.',
    securityRelevance: 'Incidents require immediate containment and a formal response plan.',
    aliases: ['incident', 'security incident', 'confirmed breach']
  },
  {
    term: 'Indicator of Compromise (IOC)',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Digital evidence or clues (like a suspicious file hash, bad IP address, or rogue registry key) that show a system has been attacked.',
    technicalDefinition: 'Forensic data, such as system log entries, file hashes, or network addresses, that identify potentially malicious activity on a system or network.',
    example: 'A known malicious SHA-256 hash or malicious C2 server IP address found in network logs.',
    securityRelevance: 'Security teams share IOCs globally to block attacks before they reach other organizations.',
    aliases: ['ioc', 'indicator of compromise', 'threat indicator']
  },
  {
    term: 'Threat Intelligence',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Gathered information and evidence about current cyber threats, attack techniques, and hacker groups to help you defend your systems.',
    technicalDefinition: 'Evidence-based knowledge, including context, mechanisms, indicators, and actionable advice about existing or emerging hazards to IT assets.',
    example: 'Feeds from Google Safe Browsing or security vendors detailing newly discovered phishing domains.',
    securityRelevance: 'Enables proactive defense rather than waiting for an attack to succeed.',
    aliases: ['threat intelligence', 'threat intel', 'cyber threat intel', 'cti']
  },
  {
    term: 'Threat Actor',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'The person, criminal group, or state-sponsored organization responsible for planning or carrying out a cyberattack.',
    technicalDefinition: 'An individual or entity that is responsible for an incident that impacts, or has the potential to impact, the safety or security of another entity.',
    example: 'A cybercrime cartel running a global ransomware campaign.',
    securityRelevance: 'Understanding the threat actor\'s motives and techniques helps predict their next attack steps.',
    aliases: ['threat actor', 'attacker', 'adversary', 'hacker']
  },
  {
    term: 'Severity',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'A rating measuring how serious and damaging a security issue or alert is (from Informational and Low up to High and Critical).',
    technicalDefinition: 'A measure of the impact and urgency associated with a security alert, vulnerability, or incident (e.g. CVSS score or alert priority).',
    example: 'A remote code execution vulnerability rated as "CRITICAL" severity requiring an emergency patch.',
    securityRelevance: 'Helps triage and fix the most dangerous security threats first.',
    aliases: ['severity', 'severity rating', 'risk severity']
  },
  {
    term: 'Risk',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'The likelihood that a bad security event will happen multiplied by how much harm or loss it would cause.',
    technicalDefinition: 'The potential for loss, damage, or destruction of an asset as a result of a threat exploiting a vulnerability (Risk = Threat × Vulnerability × Impact).',
    example: 'Leaving an unpatched laptop connected to public Wi-Fi presents high risk.',
    securityRelevance: 'Security management focuses on mitigating risk to an acceptable level.',
    aliases: ['risk', 'security risk', 'risk assessment']
  },
  {
    term: 'Vulnerability Assessment',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'A systematic scan and evaluation of computer systems to identify known security weaknesses before attackers find them.',
    technicalDefinition: 'The process of identifying, quantifying, and prioritizing the vulnerabilities in a system or application using automated scanners.',
    example: 'Running a vulnerability scanner like Nessus on corporate servers to spot missing security updates.',
    securityRelevance: 'Helps identify and fix vulnerabilities before they can be exploited.',
    aliases: ['vulnerability assessment', 'vuln scan', 'vulnerability scan']
  },
  {
    term: 'Penetration Testing',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'An authorized simulated hack where ethical security professionals test your defenses by attempting to break into your systems.',
    technicalDefinition: 'An authorized simulated cyberattack on a computer system, performed to evaluate the security of the system.',
    example: 'Hiring ethical hackers to test if they can break into your web application.',
    securityRelevance: 'Validates whether existing security defenses actually hold up against real-world attack techniques.',
    aliases: ['penetration testing', 'pentest', 'ethical hacking test']
  },
  {
    term: 'Log Analysis',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Examining computer and network records to understand what happened, spot strange patterns, or investigate a security alert.',
    technicalDefinition: 'The process of parsing, filtering, and interpreting computer-generated log records to identify security anomalies, compliance issues, and operational bugs.',
    example: 'Reviewing firewall logs to see which remote IP addresses attempted connections during the night.',
    securityRelevance: 'Essential for detecting stealthy intrusions and reconstructing timeline of events.',
    aliases: ['log analysis', 'log inspection', 'parsing logs']
  },
  {
    term: 'SIEM',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Security Information and Event Management. A central system that collects logs from hundreds of computers and flags suspicious correlations.',
    technicalDefinition: 'A security software solution that aggregates log data from multiple sources across an enterprise infrastructure, identifies deviations, and initiates alerts.',
    example: 'A SIEM alerting analysts because 50 failed logins across 10 machines were followed by an admin privilege change.',
    securityRelevance: 'Provides central visibility across complex networks for Security Operations Centers (SOC).',
    aliases: ['siem', 'security information and event management']
  },
  {
    term: 'Alert Correlation',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Connecting the dots between multiple separate alerts to reveal the bigger picture of an ongoing cyberattack.',
    technicalDefinition: 'A process that associates multiple individual security alerts based on shared attributes (IP, timestamp, user) to identify a composite attack scenario.',
    example: 'Linking a phishing email alert, a suspicious script alert, and an outbound connection alert into a single incident.',
    securityRelevance: 'Reduces alert fatigue by grouping related events together.',
    aliases: ['alert correlation', 'event correlation']
  },
  {
    term: 'Incident Response',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'The organized step-by-step procedure a team follows when discovering, containing, and recovering from a cyberattack.',
    technicalDefinition: 'An organized approach to addressing and managing the aftermath of a security breach or cyberattack, typically following Preparation, Detection, Containment, Eradication, Recovery, and Lessons Learned.',
    example: 'Following a checklist to unplug an infected computer, change passwords, and restore files from clean backups.',
    securityRelevance: 'A quick, rehearsed incident response minimizes financial loss and downtime.',
    aliases: ['incident response', 'ir', 'incident handling']
  },
  {
    term: 'Containment',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Immediately isolating an infected device (e.g. unplugging its network cable) to stop the attack from spreading to other computers.',
    technicalDefinition: 'The phase in incident handling focused on limiting the scope and magnitude of an incident to prevent further damage to systems or data.',
    example: 'Disconnecting an infected computer from the Wi-Fi so ransomware cannot spread to shared office network drives.',
    securityRelevance: 'Prevents lateral movement while the incident response team investigates.',
    aliases: ['containment', 'isolating host', 'network isolation']
  },
  {
    term: 'Eradication',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Completely eliminating malware, closing attacker backdoors, and fixing the security holes that let the attacker in.',
    technicalDefinition: 'The incident response phase where the root cause of the incident is identified and all malicious components, artifacts, and vulnerabilities are removed.',
    example: 'Deleting malicious scheduled tasks, removing malware files, and applying missing security patches.',
    securityRelevance: 'Ensures the attacker cannot simply walk back in through a lingering backdoor.',
    aliases: ['eradication', 'threat eradication', 'malware removal']
  },
  {
    term: 'Recovery',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Restoring affected computers and files back to normal safe operation, often by re-imaging devices and restoring clean backups.',
    technicalDefinition: 'The process of restoring and returning affected systems and devices to normal business operations after confirming no threat artifacts remain.',
    example: 'Restoring customer databases from a verified clean backup created before the attack began.',
    securityRelevance: 'Verify system integrity and monitor closely during recovery to ensure the infection does not recur.',
    aliases: ['recovery', 'system recovery', 'restoring backups']
  },
  {
    term: 'Threat Hunting',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'Proactively searching through networks and computers to hunt down sneaky threats that may have slipped past automated security scanners.',
    technicalDefinition: 'The proactive, iterative searching through networks and endpoints to detect and isolate advanced threats that evade existing automated security solutions.',
    example: 'A security specialist manually searching for unusual PowerShell command executions across company laptops.',
    securityRelevance: 'Reduces attacker dwell time inside a network before an incident becomes catastrophic.',
    aliases: ['threat hunting', 'cyber threat hunting']
  },
  {
    term: 'False Negative',
    category: 'SECURITY_MONITORING',
    simpleDefinition: 'A dangerous failure where security software fails to detect a real, actual attack or virus, mistakenly thinking everything is safe.',
    technicalDefinition: 'An error in binary classification where a test condition incorrectly indicates the absence of a threat or condition when it is actually present.',
    example: 'An antivirus scanner giving an "All clean" checkmark on a brand new zero-day malware file.',
    securityRelevance: 'Why defense-in-depth is necessary: never rely solely on a single security tool.',
    aliases: ['false negative', 'missed detection']
  }
];

export const GENERAL_CYBER_FOUNDATION = [
  {
    topic: 'Defense-in-Depth',
    advice: 'Never rely on a single security measure. Combine strong unique passwords, multi-factor authentication (MFA), regular backups, updated software, and cautious online habits.'
  },
  {
    topic: 'Principle of Least Privilege',
    advice: 'Only use administrator privileges when strictly necessary. Use a standard user account for daily browsing to limit what rogue downloads can touch.'
  },
  {
    topic: 'Healthy Skepticism with Links and Attachments',
    advice: 'Verify urgent requests out-of-band. Criminals exploit artificial urgency and emotional appeals to make victims click before thinking.'
  },
  {
    topic: 'Regular Offline Backups',
    advice: 'Keep regular backups of critical photos, work, and personal files on an external drive that is unplugged when not in use, protecting against ransomware.'
  }
];
