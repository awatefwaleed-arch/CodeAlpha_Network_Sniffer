from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw
from scapy.layers.inet6 import _ICMPv6
from datetime import datetime

stats = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "Other": 0
}

def analyze_packet(packet):

    print("\n" + "=" * 40)
    print("Timestamp:", datetime.fromtimestamp(float(packet.time)).strftime("%Y-%m-%d %H:%M:%S"))
    if IP in packet:
        print("Source IP:", packet[IP].src)
        print("Destination IP:", packet[IP].dst)

    elif IPv6 in packet:
        print("Source IP:", packet[IPv6].src)
        print("Destination IP:", packet[IPv6].dst)

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet or _ICMPv6 in packet:
        protocol = "ICMP"
    else:
        protocol = "Other"

    stats[protocol] += 1

    print("Protocol:", protocol)
    print("Packet Size:", len(packet), "bytes")

    if TCP in packet:
        print("Source Port:", packet[TCP].sport)
        print("Destination Port:", packet[TCP].dport)

    elif UDP in packet:
        print("Source Port:", packet[UDP].sport)
        print("Destination Port:", packet[UDP].dport)
    
    if packet.haslayer(Raw):
        payload = bytes(packet[Raw].load)
        print("Payload:", payload[:50])
    else:
        print("Payload: No Raw layer found")

print("Starting Network Sniffer...")

try:
    number = int(input("How many packets do you want to capture? "))

    if number <= 0:
        print("Please enter a number greater than zero.")

    else:
        sniff(count=number, prn=analyze_packet)

        print("\nSniffing Completed!")

        print("\n===== Network Traffic Summary =====")
        print("Total Packets:", sum(stats.values()))
        print("TCP Packets:", stats["TCP"])
        print("UDP Packets:", stats["UDP"])
        print("ICMP Packets:", stats["ICMP"])
        print("Other Packets:", stats["Other"])

except ValueError:
    print("Invalid input! Please enter numbers only.")