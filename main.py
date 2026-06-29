from scapy.all import sniff, IP, TCP
from detector import detect_port_scan, detect_syn_flood
from alerts import show_alert

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src

        if packet.haslayer(TCP):
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags

            # Detect Port Scan
            alert = detect_port_scan(src_ip, dst_port)
            if alert:
                show_alert(alert)

            # Detect SYN Flood
            if flags == "S":
                alert = detect_syn_flood(src_ip)
                if alert:
                    show_alert(alert)

def start_ids():
    print("🚀 IDS Started... Monitoring Network Traffic")
    sniff(filter="ip", prn=process_packet, store=0)

if __name__ == "__main__":
    start_ids()
