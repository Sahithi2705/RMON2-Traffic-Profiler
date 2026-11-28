
from collections import defaultdict
from capture.pcap_reader import read_pcap


def classify_application(record):
    """Identify an application using available packet metadata."""

    source_port = record.get("source_port")
    destination_port = record.get("destination_port")
    transport = record.get("transport")

    ports = {source_port, destination_port}

    # DNS
    if record.get("application") == "DNS" or 53 in ports:
        return "DNS"

    # UDP 443 is commonly QUIC / HTTP3
    if transport == "UDP" and 443 in ports:
        return "QUIC / HTTP3"

    # TCP 443 is commonly HTTPS / TLS
    if transport == "TCP" and 443 in ports:
        return "HTTPS / TLS"

    if 80 in ports:
        return "HTTP"

    if 25 in ports or 587 in ports or 465 in ports:
        return "Email"

    if 21 in ports or 20 in ports:
        return "FTP"

    if 22 in ports:
        return "SSH"

    if 3389 in ports:
        return "Remote Desktop"

    if 3306 in ports:
        return "MySQL"

    if 5432 in ports:
        return "PostgreSQL"

    return "Other"


def analyze_records(records):
    """Generate protocol and application statistics."""

    protocols = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0
    })

    applications = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0
    })

    total_bytes = 0
    total_packets = len(records)

    for record in records:

        protocol = record.get("transport", "OTHER")
        size = record.get("packet_size", 0)

        application = classify_application(record)

        # Update protocol statistics
        protocols[protocol]["packets"] += 1
        protocols[protocol]["bytes"] += size

        # Update application statistics
        applications[application]["packets"] += 1
        applications[application]["bytes"] += size

        total_bytes += size

        # Update classification in the record
        record["application"] = application

    # Calculate percentages
    for protocol, stats in protocols.items():
        stats["percentage"] = round(
            stats["packets"] / total_packets * 100, 2
        ) if total_packets else 0

    for application, stats in applications.items():
        stats["percentage"] = round(
            stats["bytes"] / total_bytes * 100, 2
        ) if total_bytes else 0

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocols": dict(protocols),
        "applications": dict(applications),
        "records": records
    }


def analyze_file(file_path):
    """Analyze an offline PCAP file."""

    records = read_pcap(file_path)

    return analyze_records(records)


if __name__ == "__main__":

    file_path = "uploads/live_capture.pcap"

    result = analyze_file(file_path)

    print("\n========== RMON2 TRAFFIC ANALYSIS ==========")

    print("\nTotal packets:", result["total_packets"])
    print("Total traffic:", result["total_bytes"], "bytes")

    print("\n========== PROTOCOL DISTRIBUTION ==========")

    for protocol, stats in result["protocols"].items():
        print(f"\nProtocol: {protocol}")
        print("Packets:", stats["packets"])
        print("Bytes:", stats["bytes"])
        print("Percentage:", stats["percentage"], "%")

    print("\n========== APPLICATION DISTRIBUTION ==========")

    for application, stats in result["applications"].items():
        print(f"\nApplication: {application}")
        print("Packets:", stats["packets"])
        print("Bytes:", stats["bytes"])
        print("Traffic share:", stats["percentage"], "%")

    print("\n========== ANALYSIS COMPLETED ==========")
