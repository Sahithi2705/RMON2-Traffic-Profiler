
# RMON2 Traffic Profiler

An RMON2-inspired network traffic profiling application built using Python, Flask, Scapy and SQLite.

The application supports offline PCAP/PCAPNG analysis and short live packet captures. It analyzes network traffic and presents protocol, application, bandwidth, host and historical session statistics through a web dashboard.

> **Note:** This is an educational RMON2-inspired prototype, not a standards-compliant RMON2 implementation. It does not implement an SNMP agent, RMON2 MIB or deep packet inspection.

## Features

- Offline PCAP and PCAPNG file analysis.
- Live packet capture using Scapy and Npcap.
- Packet metadata extraction, including timestamps, packet sizes, IP addresses, ports and transport protocols.
- Protocol distribution analysis (TCP, UDP, ICMP and others).
- Application traffic classification using protocol and port information.
- Application-wise packet count, byte count and traffic percentage.
- Average bandwidth calculation in Mbps.
- Host-wise sent and received traffic profiling.
- Directional host-to-host conversation analysis.
- SQLite-based historical session storage.
- Dashboard visualizations and individual analysis reports.
- Rule-based traffic recommendations.

## System Architecture

See [System Architecture](docs/architecture.md) for the architecture diagram and component descriptions.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application |
| Scapy | Packet capture and parsing |
| Npcap | Windows packet capture support |
| SQLite | Historical data storage |
| HTML, CSS, JavaScript | Frontend |
| Chart.js | Dashboard charts |
| Jinja2 | Dynamic page rendering |

## Project Structure

```text
RMON2-Traffic-Profiler/
├── analysis/
│   ├── bandwidth_calculator.py
│   ├── host_analyzer.py
│   ├── traffic_analyzer.py
│   ├── application_profiler.py
│   └── protocol_analyzer.py
├── capture/
│   ├── packet_capture.py
│   └── pcap_reader.py
├── database/
│   └── db.py
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── dashboard.js
├── templates/
│   ├── index.html
│   ├── history.html
│   ├── applications.html
│   └── hosts.html
├── uploads/
├── docs/
├── app.py
├── requirements.txt
└── README.md
```

## Installation and Execution

### Prerequisites

- Python 3.11 or later
- Windows 10/11
- Git
- Npcap (required for live packet capture)
- Permission to monitor the selected network interface

### 1. Clone the repository

```powershell
git clone https://github.com/Sahithi2705/RMON2-Traffic-Profiler.git
cd RMON2-Traffic-Profiler
```

### 2. Create a virtual environment

```powershell
py -m venv venv
```

### 3. Activate the environment

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```powershell
pip install -r requirements.txt
```

### 5. Run the application

```powershell
python app.py
```

Open the dashboard:

http://127.0.0.1:5000

## How to Use

1. Open the dashboard.
2. Upload a PCAP/PCAPNG file for offline analysis, or select a network interface for live capture.
3. Review protocol and application traffic statistics.
4. Examine bandwidth and host profiling results.
5. View host-to-host conversations.
6. Open Session History to access previous analysis reports.

The current live capture route captures up to 100 packets with a 15-second timeout.

## Screenshots

Add actual screenshots of the running application to `docs/screenshots/`.

Suggested screenshots:

- Main dashboard
- Protocol and application profiling
- Host statistics and conversations
- Session history

See [Screenshot Guide](docs/screenshots/README.md).

## Analysis Method and Limitations

- Application identification is heuristic and primarily based on port numbers and packet metadata.
- Encrypted traffic is not decrypted.
- The application does not perform full deep packet inspection.
- Average Mbps is calculated using the total captured bytes and the timestamp interval of the packets. It is not a measurement of maximum network capacity.
- Recommendations are based on simple traffic-share thresholds.
- The system does not automatically change network configurations.
- This project does not implement the complete RMON2 MIB or SNMP monitoring architecture.
- Chart.js is loaded through a CDN, so dashboard charts require internet access.

## Privacy and Responsible Use

Only capture network traffic on systems and networks you own or have permission to monitor. Packet captures may contain sensitive information. Do not upload private PCAP files or database contents to a public repository.

## Future Enhancements

- Configurable capture duration and packet limits.
- Improved application identification.
- Exportable traffic analysis reports.
- Configurable traffic alerts.
- Automated testing.

## License

No open-source license has been added yet.
