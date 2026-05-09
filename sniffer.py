from scapy.all import *

def packet_callback(packet):
    print("\n=== New Packet Captured ===")

    if packet.haslayer(IP):
        print("Source IP:", packet[IP].src)
        print("Destination IP:", packet[IP].dst)

    if packet.haslayer(TCP):
        print("Protocol: TCP")
    elif packet.haslayer(UDP):
        print("Protocol: UDP")
    elif packet.haslayer(ICMP):
        print("Protocol: ICMP")

    if packet.haslayer(Raw):
        print("Payload:", packet[Raw].load)

    print("============================")

sniff(filter="ip", prn=packet_callback, store=False)
