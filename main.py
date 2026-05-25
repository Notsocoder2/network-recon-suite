from scanner.tcp_connect import tcp_connect_scan
from scanner.syn_scan import syn_scan
from attacker.attack_modes import fast_scan, slow_scan, targeted_attack
from enumeration.passive_enum import enumerate_ports 
from enumeration.active_enum import active_enumeration

def main():
    target = input("Enter the target IP: ")

    print("\n==== MENU ====")
    print("1. TCP connect scan")
    print("2. SYN scan")
    print("3. Fast scan")
    print("4. Slow scan")
    print("5. Targeted attack")
    print("6. Enumeration (Banner grabbing)")
    print("7. Active Enumeration")

    choice = int(input("\nChoose an option: "))

    # TCP + SYN scan
    if choice == 1 or choice == 2:
        start_port = int(input("Enter the starting port: "))
        end_port = int(input("Enter the ending port: "))

        if choice == 1:
            tcp_connect_scan(target, start_port, end_port)
        else:
            syn_scan(target, start_port, end_port)

    # Fast + Slow scan
    elif choice == 3 or choice == 4:
        ports = list(map(int, input("Enter ports (space separated): ").split()))

        if choice == 3:
            fast_scan(target, ports)
        else:
            delay = float(input("Enter delay between scans (sec): "))
            slow_scan(target, ports, delay)

    # Targeted attack
    elif choice == 5:
        port = int(input("Enter the target port: "))
        attempts = int(input("Enter number of attempts: "))
        targeted_attack(target, port, attempts, delay=0.5)

    # Enumeration (Banner grabbing)
    elif choice == 6:
        ports = list(map(int, input("Enter open ports: ").split()))
        enumerate_ports(target, ports)

    elif choice == 7:
        ports = list(map(int, input("enter open ports: ").split()))
        active_enumeration(target, ports)

    

    else:
        print("[ERROR] Invalid option")


if __name__ == "__main__":
    main()