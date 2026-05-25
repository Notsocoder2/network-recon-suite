import socket

def probe_http(s):
    try:
        s.send(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        response = s.recv(1024).decode(errors="ignore")

        if "HTTP" in response:
            return "HTTP service detected"
        
    except:
        pass


    return None

def probe_ssh(s):
    try:
        banner = s.recv(1024).decode(errors="ignore")
        if "SSH" in banner:
            return "SSH service detected"
    except:
        pass


    return None


def probe_generic(s):
    try:
        data = s.recv(1024).decode(errors="ignore")
        if data:
            return f"Unknown service (banner:{data.strip()})"
    except:
        pass 


    return None


def identify_service(target, port, timeout=2):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connet(target, port)

        #______SSH______
        result = probe_ssh(s)
        if result:
            return result
        
        #______HTTP______

        result = probe_http(s)
        if result:
            return result
        
        #______GENERIC______

        result = probe_generic(s)
        if result:
            return result
        return "UNKNOWN SERVICE"
    
    except   Exception as e:
        return f"[ERROR]: {e}"
    
    finally:
        s.close()

def active_enumeration(target, ports):

    print("\n[Active Enumeration]\n")
    results = {}

    for port in ports:
        service = identify_service(target, port)
        results[port] = service
        print(f"Port: {port} - Service: {service}")

        return results

