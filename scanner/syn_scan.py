from scapy.all import IP, TCP, sr1, send
from datetime import datetime


def syn_scan(target, start_port, end_port):
    print(f"Starting SYN scan on {target}")
    print(f"[+] Time:{datetime.now()}\n")

    open_ports = []
    start_time = datetime.now()

    for port in range(start_port, end_port +1):
        try:

            #create SYN packet
            packet = IP(dst=target)/TCP(dport=port, flags="S")

            #send packet and wait for response
            response = sr1(packet, timeout=1, verbose=0)
            if response is None:
                continue
            #check if tcp layer exists
            if response.haslayer(TCP):
                tcp_layer = response.getlayer(TCP)

                #SYN-ACK --> open port
                if tcp_layer.flags == 0x12:
                    print(f"[OPEN] Port: {port}")
                    open_ports.append(port)

                    #send RST to close connection
                    rst_packet = IP(dst=target)/TCP(dport=port, flags="R")
                    send(rst_packet, verbose=0)

                #RST --> closed port
                elif tcp_layer.flags== 0x14:
                    pass
        except Exception as e:
            print(f"[ERROR]:{e}")

    end_time = datetime.now()
    duration = end_time - start_time    

    print("\n Scan summary:")
    print(f"Target: {target}")
    print(f"open ports: {open_ports}")
    print(f"Total open ports: {len(open_ports)}")
    print(f"Scan duration: {duration}")


#MAIN
if __name__ == "__main__":
    target = input("enter the target IP:")
    start_port = int(input("enter the starting port:"))
    end_port =  int(input("enter the ending port:"))

    syn_scan(target, start_port, end_port)
