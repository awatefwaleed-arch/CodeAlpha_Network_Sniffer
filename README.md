# CodeAlpha Network Sniffer

## Project Overview
A Python-based Network Sniffer built using Scapy to capture and analyze network packets.

## Features
- Capture a user-defined number of network packets.
- Display packet timestamps.
- Identify source and destination IP addresses (IPv4 and IPv6).
- Detect TCP, UDP, ICMP, and other protocols.
- Display packet size and source/destination ports when available.
- Display the first 50 bytes of the Raw payload when available.
- Show a summary of captured packets by protocol.

## Technologies Used
- Python
- Scapy
- Npcap

## Requirements
- Python installed
- Scapy library
- Npcap installed on Windows

## Installation
Install Scapy using:

```bash
python -m pip install scapy
```

## How to Run
Run the program from the terminal:

```bash
python network_sniffer.py
```

Enter the number of packets you want to capture when prompted.

On Windows, administrator privileges may be required for packet capture.

## Note
Use this tool only on networks and traffic you are authorized to monitor. The program displays packet information and does not decrypt encrypted traffic.
