import socket

def grab_banner(target, port, timeout=2):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((target, port))

        # ---- HTTP FIRST ----
        if port in [80, 8080, 8000]:
            s.send(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            response = s.recv(1024).decode(errors="ignore")
            return response.split("\r\n")[0]

        # ---- GENERIC BANNER ----
        try:
            banner = s.recv(1024).decode(errors="ignore").strip()
            if banner:
                return banner
        except:
            pass

        return "No banner"

    except Exception as e:
        return f"Error: {e}"

    finally:
        s.close()


def enumerate_ports(target, ports):
    print("[Enumeration result]\n")

    results = {}

    for port in ports:
        banner = grab_banner(target, port)
        results[port] = banner
        print(f"Port: {port} - Banner: {banner}")

    return results