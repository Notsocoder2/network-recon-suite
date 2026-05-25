import socket
from datetime import datetime 
def tcp_connect_scan(target,start_port,end_port):
    print(f"starting TCP connect scan on {target}")
    print(f"[+] Time:{datetime.now()}\n")

    open_ports = []

    for port in range(start_port, end_port+1):
        try:
            s= socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)

            result = s.connect_ex((target,port))

            if result == 0:
                print(f"[OPEN] Port: {port}")
                open_ports.append(port)

            s.close()
        except Exception as e:
            print(f"[ERROR] {e}")

    end_time = datetime.now()
    duration = end_time - datetime.now()


    print("\n scan summary:")
    print(f"Target: {target}")
    print(f"Open Ports: {open_ports}")
    print(f"Total open ports: {len(open_ports)}")
    print(f"scan duration: {duration}")

    #logging
    with open ("scan_log.txt","a") as f:
        f.write(f"{target} | Ports: {open_ports} | Duration: {duration}\n")

#main
if __name__ == "__main__":
    target = input("Enter the target IP: ")
    start_port = int(input("Enter the starting port:"))
    end_port = int(input("Enter the ending port: "))    

    tcp_connect_scan(target,start_port,end_port)