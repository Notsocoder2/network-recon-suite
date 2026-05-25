import time 
from scapy.all import IP,TCP, sr1
def syn_probe(target,port):
    packet = IP(dst=target)/TCP(dport=port, flags="S")
    response= sr1(packet,  timeout=1, verbose=0)

    if response and response.haslayer(TCP):
        if response.getlayer(TCP).flags == 0x12:
            return "OPEN"
    return "CLOSED"

def fast_scan(target,ports):
    print("\n [FAST SCAN]")
    for port in ports:
        status = syn_probe(target, port)
        print(f"[Port]:{port} - {status}")

def slow_scan(target, ports, delay=1):
    print("\n [SLOW SCAN])")
    for port in ports:
        status = syn_probe(target, port)
        print(f"[Port]:{port} - {status}")
        time.sleep(delay)

def targeted_attack(target, port, attempts=10,delay=0.5):
    print("\n [TARGETED ATTACK]")
    for i in range (attempts):
        status = syn_probe(target, port)
        print(f"[Attempt {i+1}] [Port]:{port} - {status}")

        #pause after every 10 ttempts
        if (i+1) % 10 == 0:
            time.sleep(0.5)

            