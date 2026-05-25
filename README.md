# Network Recon Suite

A modular Python-based cybersecurity project focused on network reconnaissance, scanning, enumeration, and basic intrusion detection concepts.

This project was developed for learning practical networking and cybersecurity fundamentals including TCP communication, SYN scanning, banner grabbing, packet sniffing, and honeypot-based monitoring.

---
#Features

## Scanning
- TCP Connect Scan
- SYN Scan using Scapy
- Fast Scan Mode
- Slow Scan Mode
- Targeted Port Probing

## Enumeration
- Passive Banner Grabbing
- Active Service Enumeration
- HTTP and SSH Detection
- Generic Service Identification

## Honeypot / IDS Features
- Fake SSH Honeypot
- Login Attempt Logging
- Brute-force Detection
- Username Spray Detection
- SYN Scan Detection
- Global Traffic Monitoring
- IP Blocking Logic

---

# Technologies Used

- Python
- Socket Programming
- Scapy
- Multithreading
- Packet Sniffing
- TCP/IP Networking

---

# Project Structure

```bash
network-recon-suite/
│
├── attacker/
│   └── attack_modes.py
│
├── enumeration/
│   ├── passive_enum.py
│   └── active_enum.py
│
├── scanner/
│   ├── tcp_connect.py
│   └── syn_scan.py
│
├── server/
│   └── server.py
│
├── logs/
│
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
