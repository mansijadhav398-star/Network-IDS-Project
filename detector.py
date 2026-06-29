from collections import defaultdict
import time
from config import PORT_SCAN_THRESHOLD, SYN_FLOOD_THRESHOLD, TIME_WINDOW

port_scan_tracker = defaultdict(list)
syn_tracker = defaultdict(list)

def detect_port_scan(src_ip, dst_port):
    current_time = time.time()
    port_scan_tracker[src_ip].append((dst_port, current_time))

    # Remove old entries
    port_scan_tracker[src_ip] = [
        (port, t) for port, t in port_scan_tracker[src_ip]
        if current_time - t < TIME_WINDOW
    ]

    unique_ports = set(port for port, _ in port_scan_tracker[src_ip])

    if len(unique_ports) > PORT_SCAN_THRESHOLD:
        return f"⚠️ Port Scan Detected from {src_ip}"

def detect_syn_flood(src_ip):
    current_time = time.time()
    syn_tracker[src_ip].append(current_time)

    syn_tracker[src_ip] = [
        t for t in syn_tracker[src_ip]
        if current_time - t < TIME_WINDOW
    ]

    if len(syn_tracker[src_ip]) > SYN_FLOOD_THRESHOLD:
        return f"🚨 SYN Flood Attack from {src_ip}"
