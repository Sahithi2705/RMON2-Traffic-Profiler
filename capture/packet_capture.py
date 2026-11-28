
from scapy.all import sniff, get_if_list, get_if_addr, wrpcap
from scapy.config import conf
from pathlib import Path
from datetime import datetime

# Enable Npcap backend
conf.use_pcap = True


def list_interfaces():
    """List available network interfaces."""
    interfaces = []

    for name in get_if_list():
        try:
            ip_address = get_if_addr(name)
        except Exception:
            ip_address = "Unavailable"

        interfaces.append({
            "name": name,
            "ip_address": ip_address
        })

    return interfaces


def capture_live(
    interface,
    count=100,
    timeout=30,
    output_file=None
):
    """
    Capture live packets from a selected interface.

    count: Maximum packets to capture.
    timeout: Maximum capture duration in seconds.
    output_file: Optional PCAP output path.
    """

    if not interface:
        raise ValueError("Please select a network interface.")

    if interface not in get_if_list():
        raise ValueError("Invalid network interface.")

    print(f"Starting capture on: {interface}")
    print(f"Maximum packets: {count}")
    print(f"Timeout: {timeout} seconds")

    packets = sniff(
        iface=interface,
        count=count,
        timeout=timeout,
        store=True
    )

    print(f"Captured {len(packets)} packets.")

    if output_file and packets:
        output_path = Path(output_file)
        output_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        wrpcap(str(output_path), packets)
        print(f"Saved capture to: {output_path}")

    return packets


def analyze_live_packets(packets):
    """Convert captured packets into structured records."""

    from capture.pcap_reader import extract_packet

    records = []

    for packet in packets:
        try:
            records.append(extract_packet(packet))
        except Exception as error:
            print(f"Packet skipped: {error}")

    return records


if __name__ == "__main__":

    interfaces = list_interfaces()

    print("\nAVAILABLE NETWORK INTERFACES")

    for index, interface in enumerate(interfaces):
        print(
            f"{index}. {interface['name']} "
            f"| IP: {interface['ip_address']}"
        )

    if not interfaces:
        print("No network interfaces found.")
        raise SystemExit(1)

    selected = int(input("\nSelect interface number: "))

    if selected < 0 or selected >= len(interfaces):
        raise ValueError("Invalid selection.")

    selected_interface = interfaces[selected]["name"]

    packets = capture_live(
        interface=selected_interface,
        count=100,
        timeout=30,
        output_file="uploads/live_capture.pcap"
    )

    records = analyze_live_packets(packets)

    print("\nCAPTURE SUMMARY")
    print("Total packets:", len(records))

    if records:
        print("\nFirst packet:")
        print(records[0])
