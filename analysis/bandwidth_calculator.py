
from collections import defaultdict


def calculate_bandwidth(records):
    """Calculate application-wise traffic and bandwidth statistics."""

    applications = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0
    })

    total_bytes = 0

    # Application-wise traffic calculation
    for record in records:
        app = record.get("application", "Other")
        size = int(record.get("packet_size", 0))

        applications[app]["packets"] += 1
        applications[app]["bytes"] += size
        total_bytes += size

    # Calculate application traffic percentages
    results = {}

    for app, stats in applications.items():
        results[app] = {
            "packets": stats["packets"],
            "bytes": stats["bytes"],
            "percentage": round(
                stats["bytes"] / total_bytes * 100, 2
            ) if total_bytes > 0 else 0
        }

    # Extract valid packet timestamps
    timestamps = []

    for record in records:
        timestamp = record.get("timestamp")

        if timestamp is not None:
            try:
                timestamps.append(float(timestamp))
            except (ValueError, TypeError):
                continue

    # Calculate actual capture duration
    if len(timestamps) >= 2:
        duration = max(timestamps) - min(timestamps)
    else:
        duration = 0.0

    # Prevent misleading bandwidth values
    if duration > 0:
        average_mbps = (
            total_bytes * 8
        ) / (duration * 1_000_000)
    else:
        average_mbps = 0.0

    return {
        "total_packets": len(records),
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 4),
        "duration_seconds": round(duration, 6),
        "average_mbps": round(average_mbps, 4),
        "applications": results
    }
