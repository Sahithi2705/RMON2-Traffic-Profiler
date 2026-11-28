
from collections import defaultdict


def analyze_hosts(records):
    """Analyze traffic generated and received by each host."""

    hosts = defaultdict(lambda: {
        "sent_packets": 0,
        "received_packets": 0,
        "sent_bytes": 0,
        "received_bytes": 0
    })

    conversations = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0,
        "applications": set()
    })

    for record in records:

        source = record.get("source_ip", "Unknown")
        destination = record.get("destination_ip", "Unknown")

        size = record.get("packet_size", 0)
        application = record.get("application", "Other")

        # Source host statistics
        hosts[source]["sent_packets"] += 1
        hosts[source]["sent_bytes"] += size

        # Destination host statistics
        hosts[destination]["received_packets"] += 1
        hosts[destination]["received_bytes"] += size

        # Directional host-to-host conversation
        key = (source, destination)

        conversations[key]["packets"] += 1
        conversations[key]["bytes"] += size
        conversations[key]["applications"].add(application)

    top_hosts = sorted(
        hosts.items(),
        key=lambda item: item[1]["sent_bytes"],
        reverse=True
    )

    top_conversations = sorted(
        conversations.items(),
        key=lambda item: item[1]["bytes"],
        reverse=True
    )

    return {
        "total_hosts": len(hosts),

        "top_hosts": [
            {
                "ip": ip,
                **stats
            }
            for ip, stats in top_hosts[:5]
        ],

        "all_hosts": [
            {
                "ip": ip,
                **stats
            }
            for ip, stats in top_hosts
        ],

        "conversations": [
            {
                "source": source,
                "destination": destination,
                "packets": stats["packets"],
                "bytes": stats["bytes"],
                "applications": sorted(stats["applications"])
            }
            for (source, destination), stats
            in top_conversations[:10]
        ]
    }
