
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, DNS, ICMP
from pathlib import Path
from collections import Counter


def identify_transport(packet):
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    return "OTHER"


def extract_packet(packet):

    record = {
        "timestamp": float(packet.time),
        "packet_size": len(packet),
        "source_ip": "Unknown",
        "destination_ip": "Unknown",
        "source_port": None,
        "destination_port": None,
        "transport": identify_transport(packet),
        "application": "Other"
    }

    if IP in packet:
        record["source_ip"] = packet[IP].src
        record["destination_ip"] = packet[IP].dst

    elif IPv6 in packet:
        record["source_ip"] = packet[IPv6].src
        record["destination_ip"] = packet[IPv6].dst

    if TCP in packet:
        record["source_port"] = int(packet[TCP].sport)
        record["destination_port"] = int(packet[TCP].dport)

    elif UDP in packet:
        record["source_port"] = int(packet[UDP].sport)
        record["destination_port"] = int(packet[UDP].dport)

    ports = {
        record["source_port"],
        record["destination_port"]
    }

    if DNS in packet:
        record["application"] = "DNS"
    elif 443 in ports:
        record["application"] = "HTTPS"
    elif 80 in ports:
        record["application"] = "HTTP"
    elif 53 in ports:
        record["application"] = "DNS"
    elif 25 in ports or 587 in ports:
        record["application"] = "Email"
    elif 20 in ports or 21 in ports:
        record["application"] = "FTP"
    elif 22 in ports:
        record["application"] = "SSH"
    elif 3389 in ports:
        record["application"] = "RDP"

    return record


def read_pcap(file_path):

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(
            f"PCAP file not found: {file_path}"
        )

    records = []

    with PcapReader(str(file_path)) as packets:
        for packet in packets:
            try:
                records.append(extract_packet(packet))
            except Exception as error:
                print(f"Skipping packet: {error}")

    return records


def analyze_pcap(file_path):

    records = read_pcap(file_path)

    protocol_stats = Counter()
    application_stats = Counter()
    host_stats = Counter()

    for record in records:
        protocol_stats[record["transport"]] += 1

        application_stats[
            record["application"]
        ] += record["packet_size"]

        host_stats[
            record["source_ip"]
        ] += record["packet_size"]

    return {
        "total_packets": len(records),
        "total_bytes": sum(
            r["packet_size"] for r in records
        ),
        "protocol_stats": dict(protocol_stats),
        "application_stats": dict(application_stats),
        "host_stats": dict(host_stats),
        "records": records
    }
