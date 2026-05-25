import socket
import time
import os
from datetime import datetime
import threading
from collections import defaultdict

# =========================
# [ADDED] SCAPY IMPORTS
# Why: Scapy lets us inspect raw packets at the network layer.
# Application-layer code (socket servers) never sees SYN-only packets
# because the OS TCP stack drops connections that don't complete the
# 3-way handshake. Scapy bypasses the OS stack entirely.
# =========================
from scapy.all import sniff, IP, TCP

# =========================
# TRACKING STRUCTURES
# =========================
ip_attempts = {}        # tracks login attempts per IP
blocked_ips = {}        # IPs that are currently blocked
username_attempts = {}  # tracks attempts per username
global_attempts = []    # global rolling window of all attempts

# Why: We need a separate structure because SYN events happen at the
# packet level, not the login level. 
syn_tracker = defaultdict(list)  # { src_ip: [timestamps of SYN packets] }

# =========================
# CONFIGURATION
# =========================
MAX_ATTEMPTS_PER_IP     = 5    # brute-force threshold per IP
MAX_USERNAME_ATTEMPTS   = 10   # threshold per username across all IPs
MAX_GLOBAL_ATTEMPTS     = 50   # global traffic threshold (per 60 seconds)
BLOCK_DURATION          = 60   # seconds an IP stays blocked
SYN_THRESHOLD           = 10   # [ADDED] SYN packets in 10 s = scan alert
SYN_WINDOW              = 10   # [ADDED] sliding window in seconds

FAKE_BANNER = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"
FAKE_PROMPT = "login: "
FAKE_PASS   = "Password: "

ports = [12348, 8080, 9090]  # ports the server listens on

# =========================
# LOGGING FUNCTION 
# =========================
def log_attempt(ip, username, password):
    """Write every login attempt to a log file with a timestamp."""
    os.makedirs("logs", exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = (
        f"[{timestamp}] "
        f"IP={ip} "
        f"USER={username} "
        f"PASS={password}\n"
    )
    with open("logs/log.txt", "a") as f:
        f.write(log_entry)
    print(f"[LOG] {log_entry.strip()}")

# =========================
# check if an IP is currently blocked
# =========================
def is_blocked(ip):
    """Return True if the IP is in the block list and the block hasn't expired."""
    if ip in blocked_ips:
        if time.time() - blocked_ips[ip] < BLOCK_DURATION:
            return True
        else:
            del blocked_ips[ip]  # block expired, remove it
    return False

# =========================
#  record an attempt and run all detection checks 
# =========================
def record_and_check(ip, username, password):
    """
    Log the attempt, update all tracking structures, and run
    brute-force / username / global traffic detection.
    All of this is application-layer detection (requires a full login attempt).
    """
    log_attempt(ip, username, password)
    now = time.time()

    # --- Per-IP brute-force detection ---
    ip_attempts.setdefault(ip, [])
    ip_attempts[ip].append(now)
    ip_attempts[ip] = [t for t in ip_attempts[ip] if now - t < 60]
    if len(ip_attempts[ip]) > MAX_ATTEMPTS_PER_IP:
        blocked_ips[ip] = now
        print(f"\n[ALERT][BRUTE-FORCE] {ip} blocked "
              f"({len(ip_attempts[ip])} attempts in 60 s)\n")

    # --- Per-username detection ---
    username_attempts.setdefault(username, [])
    username_attempts[username].append(now)
    username_attempts[username] = [
        t for t in username_attempts[username] if now - t < 60
    ]
    if len(username_attempts[username]) > MAX_USERNAME_ATTEMPTS:
        print(f"\n[ALERT][USERNAME SPRAY] "
              f"Username '{username}' tried {len(username_attempts[username])} "
              f"times in 60 s\n")

    # --- Global traffic detection ---
    global_attempts.append(now)
    recent_global = [t for t in global_attempts if now - t < 60]
    global_attempts.clear()
    global_attempts.extend(recent_global)
    if len(global_attempts) > MAX_GLOBAL_ATTEMPTS:
        print(f"\n[ALERT][GLOBAL FLOOD] "
              f"{len(global_attempts)} login attempts in the last 60 s\n")

# =========================
# CLIENT HANDLER  
# It only fires when a TCP connection is *fully established* (3-way handshake
# complete). A SYN scanner never completes the handshake, so this function
# would never see those probes — that is exactly why we need Scapy below.
# =========================
def handle_client(conn, addr, port):
    """
    Pretend to be an SSH server, collect credentials, run IDS checks.
    Called once per accepted TCP connection.
    """
    ip = addr[0]
    print(f"[+] Connection from {ip} on port {port}")

    if is_blocked(ip):
        print(f"[BLOCKED] {ip} tried to connect but is blocked.")
        conn.close()
        return

    try:
        conn.sendall(FAKE_BANNER.encode())
        conn.sendall(FAKE_PROMPT.encode())

        username_data = conn.recv(1024)
        if not username_data:
            conn.close()
            return
        username = username_data.decode(errors="ignore").strip()

        conn.sendall(FAKE_PASS.encode())

        password_data = conn.recv(1024)
        if not password_data:
            conn.close()
            return
        password = password_data.decode(errors="ignore").strip()

        conn.sendall(b"Access denied.\r\n")

        record_and_check(ip, username, password)

    except Exception as e:
        print(f"[ERROR] handle_client: {e}")
    finally:
        conn.close()

# =========================
# SERVER STARTER  
# =========================
def start_server(port):
    """
    Bind to a port and accept connections forever.
    Each connection is handed off to handle_client() in its own thread
    so the accept loop is never blocked.
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(5)
    print(f"[*] Honeypot listening on port {port}")

    while True:
        try:
            conn, addr = server.accept()
            client_thread = threading.Thread(
                target=handle_client,
                args=(conn, addr, port),
                daemon=True
            )
            client_thread.start()
        except Exception as e:
            print(f"[ERROR] start_server({port}): {e}")

# =========================
#  SYN PACKET CALLBACK
# Why: sniff() calls this function for every packet that matches the
# BPF filter ("tcp"). We inspect the TCP flags; if only the SYN bit is
# set the packet was never part of a completed handshake — classic scanner
# behaviour (nmap -sS, masscan, etc.).
# This runs at the NETWORK layer, so it catches probes the socket
# server never sees.
# =========================
def detect_syn(packet):
    """
    Called by Scapy for every TCP packet captured on the wire.
    Detects SYN-only packets and alerts if a single IP sends too many
    in a short window (= port/SYN scan).
    """
    if packet.haslayer(IP) and packet.haslayer(TCP):
        tcp_layer = packet[TCP]

        # "S" means only the SYN flag is set (not SYN-ACK, not data)
        if tcp_layer.flags == "S":
            src_ip     = packet[IP].src
            dst_port   = tcp_layer.dport
            current_time = time.time()

            # Record this SYN timestamp for the source IP
            syn_tracker[src_ip].append(current_time)

            # Slide the window: discard timestamps older than SYN_WINDOW seconds
            syn_tracker[src_ip] = [
                t for t in syn_tracker[src_ip]
                if current_time - t < SYN_WINDOW
            ]

            print(f"[SYN] {src_ip} -> PORT {dst_port} "
                  f"(total in window: {len(syn_tracker[src_ip])})")

            # If the IP sent more SYN packets than the threshold, raise an alert
            if len(syn_tracker[src_ip]) > SYN_THRESHOLD:
                print(
                    f"\n[ALERT][SYN SCAN DETECTED] "
                    f"{src_ip} sent {len(syn_tracker[src_ip])} SYN packets "
                    f"in {SYN_WINDOW} seconds!\n"
                )

# =========================
# [ADDED] PACKET SNIFFER STARTER
# Why: sniff() is a blocking call — it loops forever capturing packets.
# It MUST run in its own thread so it does not block the main thread
# (which starts the socket servers) or any handle_client() thread.
# Making it a daemon thread means it exits automatically when the
# main program exits, so we don't need to manage its shutdown manually.
# =========================
def start_sniffer():
    """
    Launch Scapy's packet sniffer.
    Captures only TCP packets (BPF filter keeps CPU usage low).
    store=0 means Scapy does not keep packets in RAM — important for
    a long-running server to avoid memory leaks.
    """
    print("[*] Starting packet sniffer (Scapy)...\n")
    sniff(
        filter="tcp",   # BPF filter: capture only TCP packets
        prn=detect_syn, # callback for each captured packet
        store=0         # do not store packets in memory
    )

# =========================
# MAIN
# =========================
if __name__ == "__main__":

    # --- [ADDED] Start the packet sniffer in a background daemon thread ---
    # Why here: it must be running before the socket servers start so that
    # the very first SYN packet to any port is captured.
    sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniffer_thread.start()

    # --- Start one server thread per port (unchanged logic) ---
    for port in ports:
        server_thread = threading.Thread(
            target=start_server,
            args=(port,),
            daemon=True
        )
        server_thread.start()

    # --- Keep the main thread alive  ---
    # Without this the program would exit immediately because all
    # worker threads are daemon threads.
    print("[*]. Press Ctrl+C to stop.\n")
    while True:
        time.sleep(1)