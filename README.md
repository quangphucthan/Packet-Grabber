# Packet-Grabber

A Python program that captures network traffic (or reads a `.pcap`/`.pcapng` file), extracts key fields from each packet, and writes those events to a structured JSON Lines (JSONL) log file.

## Features

- **Live Packet Capture**: Capture network traffic in real-time from a specified network interface
- **PCAP File Reading**: Read and parse existing `.pcap` or `.pcapng` files
- **Protocol Support**: Extracts information from multiple protocols including:
  - Ethernet (MAC addresses)
  - IP/IPv6 (source and destination addresses)
  - TCP (ports and flags)
  - UDP (ports and DNS detection)
  - ICMP (ping/echo requests)
  - ARP (address resolution)
- **Structured Output**: Writes packet data to JSON Lines format for easy processing
- **Raw Packet Data**: Optional inclusion of raw packet hex data for deep packet analysis
- **Graceful Shutdown**: Clean exit handling with Ctrl+C support

## Installation

### Prerequisites

- Python 3.12+
- `scapy` library (required for packet capture and pcap reading)

### Setup

1. Clone or navigate to the repository:

   ```bash
   cd Packet-Grabber
   ```

2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

   Or install just the essential package:

   ```bash
   pip install scapy
   ```

## Usage

### Reading from a PCAP File

```bash
python capture_logger.py --pcap <path-to-file.pcapng> [--out output.jsonl] [--overwrite] [--raw]
```

**Example:**

```bash
python capture_logger.py --pcap dns_examples.pcapng --out dns_log.jsonl
```

### Live Packet Capture

```bash
python capture_logger.py --live --interface <interface-name> [--out output.jsonl] [--overwrite] [--raw]
```

**Example:**

```bash
python capture_logger.py --live --interface en0 --out capture.jsonl
```

To list available network interfaces on your system:

```bash
# macOS/Linux
ifconfig

# Windows
ipconfig
```

### Command-line Options

- `--pcap <FILE>`: Read packets from a `.pcap` or `.pcapng` file (mutually exclusive with `--live`)
- `--live`: Capture packets from a live network interface (mutually exclusive with `--pcap`)
- `-i, --interface <INTERFACE>`: Specify the network interface for live capture (required with `--live`)
- `--out <FILE>`: Output JSONL file (default: `capture_log.jsonl`)
- `--overwrite`: Overwrite the output file instead of appending
- `--raw`: Include raw packet hex data in output (can result in large files)
- `--flush-every <N>`: Flush output buffer every N packets (default: 50)

## Output Format

Each line in the output JSONL file contains a JSON object with the following fields:

```json
{
  "ts": "2025-10-16T14:30:45.123456Z",
  "eth_src": "aa:bb:cc:dd:ee:ff",
  "eth_dst": "11:22:33:44:55:66",
  "src_ip": "192.168.1.100",
  "dst_ip": "8.8.8.8",
  "src_port": 12345,
  "dst_port": 443,
  "protocol": "TCP",
  "length": 1234,
  "info": "TCP SYN ACK"
}
```

### Field Descriptions

- **ts**: Timestamp in ISO 8601 format (UTC)
- **eth_src/eth_dst**: Ethernet (MAC) addresses
- **src_ip/dst_ip**: Source and destination IP addresses (IPv4 or IPv6)
- **src_port/dst_port**: Source and destination ports (for TCP/UDP)
- **protocol**: Protocol type (TCP, UDP, ICMP, ARP, OTHER)
- **length**: Total packet length in bytes
- **info**: Human-readable packet information (e.g., TCP flags, DNS queries)
- **raw_pkt_hex** (optional): Hexadecimal representation of entire packet (only with `--raw`)

## Examples

### Example 1: Analyze DNS Traffic

```bash
python capture_logger.py --pcap dns_examples.pcapng --out dns_analysis.jsonl
```

### Example 2: Live Capture HTTP Traffic

```bash
python capture_logger.py --live --interface en0 --out http_capture.jsonl
```

### Example 3: Capture with Raw Data

```bash
python capture_logger.py --pcap basic_http.pcapng --out detailed_capture.jsonl --raw
```

## Known Limitations & Troubleshooting

The repository includes example PCAP files:

- Privilege Errors in Live Mode: If you see a "Permission Denied" or similar error when using `--live`, it is because live packet sniffing requires `administrator/root` privileges. Please run the command again with sudo.

- Malformed Packets: The script is designed to skip malformed packets and log a warning to standard error rather than crashing. If you see missing packets in your output, check the console for these warnings.

- Live Capture Not Possible: If you cannot run live capture on your system, the offline `--pcap` mode provides full functionality, and you can capture through Wireshark then run the script.

## Requirements

See `requirements.txt` for all dependencies. Key packages:

- **scapy**: Packet manipulation library (required)

## Notes

- Live packet capture may require elevated privileges (run with `sudo` on macOS/Linux)
- The program flushes output periodically to prevent data loss
- Press `Ctrl+C` to gracefully stop live capture
- Large PCAP files or using `--raw` flag can produce large output files
- Timestamp is set to packet capture time when available, otherwise current UTC time
