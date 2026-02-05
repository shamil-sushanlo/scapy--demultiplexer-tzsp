from scapy.all import sniff, UDP, wrpcap, bind_layers, Ether
from scapy.contrib.tzsp import TZSP
import time
import os
import signal
import sys
import threading

TZSP_PORT = 37008
PCAP_DIR = "./tzsp_logs"
ROTATE_SECONDS = 60


try:
    os.makedirs(PCAP_DIR, exist_ok=True)
    print(f"[+] Directory ready: {os.path.abspath(PCAP_DIR)}")
except Exception as e:
    print(f"[-] ERROR creating directory: {e}")
    sys.exit(1)

bind_layers(UDP, TZSP, sport=TZSP_PORT)
bind_layers(UDP, TZSP, dport=TZSP_PORT)

packets = []
current_start = int(time.time())
lock = threading.Lock()

def rotate():
    global packets, current_start
    
    with lock:
        if not packets:
            print(f"[*] No packets to rotate at {time.strftime('%H:%M:%S')}")
            current_start = int(time.time())
            return

        fname = f"{PCAP_DIR}/tzsp_{current_start}.pcap"
        try:
            wrpcap(fname, packets)
            print(f"[+] Written {len(packets)} packets to {fname}")
        except Exception as e:
            print(f"[-] ERROR writing pcap: {e}")
        
        packets = []
        current_start = int(time.time())

def rotation_timer():
    while True:
        time.sleep(ROTATE_SECONDS)
        rotate()

from scapy.all import DNS

def handler(pkt):
    global packets
    
    if pkt.haslayer(TZSP):
        try:
            if Ether in pkt:
                with lock:
                    inner = pkt[Ether]
                    packets.append(inner)
                    
                    if DNS in inner:
                        dns = inner[DNS]
                        
                        if dns.qr == 0 and dns.qd:
                            domain = dns.qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                            qtype = dns.qd.qtype
                            print(f"[DNS Q] {domain} (type={qtype})")
                        
                        elif dns.qr == 1 and dns.an:
                            for i in range(dns.ancount):
                                answer = dns.an[i]
                                if hasattr(answer, 'rdata'):
                                    print(f"[DNS A] {answer.rrname.decode('utf-8', errors='ignore').rstrip('.')} -> {answer.rdata}")
                    
                    if len(packets) % 50 == 0:
                        print(f"[*] Total captured: {len(packets)}")
                        
        except Exception as e:
            print(f"[ERROR] {e}")

def shutdown(sig, frame):
    print("\n[*] Shutting down...")
    rotate()
    sys.exit(0)

signal.signal(signal.SIGTERM, shutdown)
signal.signal(signal.SIGINT, shutdown)

print(f"[*] Listening for TZSP on 'WireGuard Tunnel', port {TZSP_PORT}")
print(f"[*] Saving to: {os.path.abspath(PCAP_DIR)}")
print(f"[*] Rotation interval: {ROTATE_SECONDS}s")
print(f"[*] Press Ctrl+C to stop\n")

timer_thread = threading.Thread(target=rotation_timer, daemon=True)
timer_thread.start()

try:
    sniff(
        iface="WireGuard Tunnel",
        filter="udp port 37008",
        prn=handler,
        store=False
    )
except Exception as e:
    print(f"[-] Sniffing error: {e}")
    rotate()