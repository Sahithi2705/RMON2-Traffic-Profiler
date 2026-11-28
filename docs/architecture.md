
# System Architecture

## Overview

The RMON2 Traffic Profiler processes offline packet captures and live network traffic through a common packet analysis pipeline.

## Architecture Diagram

```mermaid
flowchart TD
    A[PCAP / PCAPNG Upload] --> C[Packet Parsing]
    B[Live Network Interface] --> D[Scapy Live Capture]
    D --> C

    C --> E[Packet Metadata Extraction]

    E --> F[Protocol and Application Analysis]

    F --> G[Bandwidth Calculation]
    F --> H[Host Profiling]
    F --> I[Conversation Analysis]

    G --> J[(SQLite Database)]
    H --> J
    I --> J
    F --> J

    J --> K[Flask Web Application]

    K --> L[Traffic Dashboard]
    K --> M[Session History]
    K --> N[Analysis Reports]
    K --> O[Rule-Based Recommendations]
```

## Main Components

| Component | File | Responsibility |
|---|---|---|
| Web application | app.py | Flask routes and application workflow |
| PCAP reader | capture/pcap_reader.py | Reads offline packet captures |
| Live capture | capture/packet_capture.py | Captures packets using Scapy |
| Traffic analysis | analysis/traffic_analyzer.py | Protocol and application classification |
| Bandwidth calculation | analysis/bandwidth_calculator.py | Traffic and bandwidth statistics |
| Host analysis | analysis/host_analyzer.py | Host and conversation profiling |
| Database | database/db.py | Stores and retrieves analysis sessions |
| Frontend | templates/ and static/ | Dashboard and reports |

## Processing Workflow

1. The user uploads a PCAP file or selects a live network interface.
2. Scapy reads or captures packets.
3. Packet metadata is extracted.
4. Protocol and application categories are identified.
5. Bandwidth and application traffic statistics are calculated.
6. Host statistics and directional conversations are generated.
7. Results are stored in SQLite.
8. Flask displays the analysis through the dashboard and historical reports.

## Database Design

The application uses SQLite with the following tables:

- sessions
- application_stats
- protocol_stats
- host_stats
- conversations

## Relationship with RMON2

The project demonstrates application-layer and host-level network traffic profiling concepts associated with RMON2.

It is an educational prototype and does not implement standard RMON2 MIB objects, an SNMP agent or communication with an SNMP network management station.
```
