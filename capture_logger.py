# capture_logger.py
import argparse
import json
import time
import signal
import os
from datetime import datetime, timezone

# Try scapy first (recommended)
try:
    from scapy.all import sniff, rdpcap, Ether, IP, IPv6, TCP, UDP, ICMP, ARP
    SCAPY_AVAILABLE = True
except Exception as e:
    SCAPY_AVAILABLE = False

# Optional: pyshark fallback for environments where scapy is unavailable for offline mode
try:
    import pyshark
    PYSHARK_AVAILABLE = True
except Exception:
    PYSHARK_AVAILABLE = False

PACKET_COUNT = 0
SHUTDOWN = False

def iso_ts(ts=None):
    if ts is None:
        dt = datetime.now(timezone.utc)
    else:
        dt = datetime.fromtimestamp(float(ts), timezone.utc)
    return dt.isoformat(timespec='microseconds').replace('+00:00','Z')

def extract_packet_info_scapy(pkt):
    """Return dict matching spec from a scapy packet."""
    info = {
        "ts": iso_ts(pkt.time) if hasattr(pkt, 'time') else iso_ts(),
        "eth_src": None, "eth_dst": None,
        "src_ip": None, "dst_ip": None,
        "src_port": None, "dst_port": None,
        "protocol": "OTHER",
        "length": len(pkt),
        "info": ""
    }
    try:
        if Ether in pkt:
            eth = pkt[Ether]
            info["eth_src"] = eth.src
            info["eth_dst"] = eth.dst
    except Exception:
        pass

    # ARP
    if ARP in pkt:
        arp = pkt[ARP]
        info["protocol"] = "ARP"
        info["src_ip"] = arp.psrc
        info["dst_ip"] = arp.pdst
        info["info"] = f"ARP {arp.op} {arp.psrc} -> {arp.pdst}"
        return info

    # IP / IPv6
    if IP in pkt or IPv6 in pkt:
        ip = pkt[IP] if IP in pkt else pkt[IPv6]
        info["src_ip"] = ip.src
        info["dst_ip"] = ip.dst

        # TCP
        if TCP in pkt:
            tcp = pkt[TCP]
            info["protocol"] = "TCP"
            info["src_port"] = int(tcp.sport)
            info["dst_port"] = int(tcp.dport)
            flags = []
            if tcp.flags & 0x02: flags.append("SYN")
            if tcp.flags & 0x10: flags.append("ACK")
            if tcp.flags & 0x01: flags.append("FIN")
            if tcp.flags & 0x04: flags.append("RST")
            info["info"] = "TCP " + " ".join(flags) if flags else "TCP"
            return info

        # UDP
        if UDP in pkt:
            udp = pkt[UDP]
            info["protocol"] = "UDP"
            info["src_port"] = int(udp.sport)
            info["dst_port"] = int(udp.dport)
            # Basic DNS detection
            try:
                if udp.dport == 53 or udp.sport == 53:
                    # parse DNS if present
                    if pkt.haslayer('DNS'):
                        dns = pkt.getlayer('DNS')
                        q = dns.qd.qname.decode() if dns.qd else None
                        info["info"] = f"DNS query {q}" if q else "DNS"
                    else:
                        info["info"] = "UDP (possible DNS)"
                else:
                    info["info"] = "UDP"
            except Exception:
                info["info"] = "UDP"
            return info

        # ICMP
        if ICMP in pkt:
            info["protocol"] = "ICMP"
            info["info"] = "ICMP"
            return info

    # fallback
    info["info"] = pkt.summary() if hasattr(pkt, 'summary') else "Unknown packet"
    return info

def handle_packet(pkt, out_fh, args):
    global PACKET_COUNT
    PACKET_COUNT += 1
    try:
        data = extract_packet_info_scapy(pkt)
    except Exception as e:
        # log a warning to stderr
        print(f"Warning: failed to process packet: {e}", flush=True)
        return
    # Optionally include raw hex
    if args.raw:
        data['raw_pkt_hex'] = bytes(pkt).hex()
        data['raw'] = True
    out_fh.write(json.dumps(data) + "\n")
    # flush periodically
    if PACKET_COUNT % args.flush_every == 0:
        out_fh.flush()

def graceful_shutdown(signum, frame):
    global SHUTDOWN
    print("\nReceived shutdown signal. Exiting gracefully...", flush=True)
    SHUTDOWN = True

# Printing to output directory
def ensure_output_path(out_path):
    dirpath = os.path.dirname(out_path)
    if not dirpath:
        dirpath = "output"
        os.makedirs(dirpath, exist_ok=True)
        return os.path.join(dirpath, os.path.basename(out_path))
    else:
        os.makedirs(dirpath, exist_ok=True)
        return out_path

def run_pcap_mode(pcapfile, out_path, args):
    if not SCAPY_AVAILABLE:
        if PYSHARK_AVAILABLE:
            # Implement pyshark reading fallback
            raise RuntimeError("Please install scapy or use the provided pyshark fallback (not implemented in skeleton).")
        else:
            raise RuntimeError("Scapy is required for pcap mode. Install scapy via pip.")
    packets = rdpcap(pcapfile)
    final_out = ensure_output_path(out_path)
    with open(final_out, "a" if not args.overwrite else "w") as fh:
        for pkt in packets:
            handle_packet(pkt, fh, args)
    print(f"Wrote {PACKET_COUNT} packets to {final_out}")

def run_live_mode(interface, out_path, args):
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy required for live capture.")
    print(f"Starting live capture on {interface} (Ctrl+C to stop)")
    final_out = ensure_output_path(out_path)
    with open(final_out, "a" if not args.overwrite else "w") as fh:
        # sniff with a callback
        sniff(iface=interface, prn=lambda p: handle_packet(p, fh, args),
              store=False, stop_filter=lambda x: SHUTDOWN)

def main():
    parser = argparse.ArgumentParser(description="Packet capture logger (Milestone 1)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pcap", help="Read packets from pcap/pcapng file")
    group.add_argument("--live", action='store_true', help="Capture live from interface")
    parser.add_argument("-i", "--interface", help="Interface for live capture (required with --live)")
    
    ## Output options to create a folder automatically (currently writing to JSONL)
    parser.add_argument("--out", default="output/capture_log.jsonl", help="Output JSONL file")
    
    parser.add_argument("--overwrite", action='store_true', help="Overwrite output file")
    parser.add_argument("--raw", action='store_true', help="Include raw packet hex (can be large)")
    parser.add_argument("--flush-every", type=int, default=50, help="Flush every N packets")
    args = parser.parse_args()

    # Ensure output directory exists and automatically create it if needed
    output_dir = os.path.dirname(args.out)
    if output_dir:  # Only create if there's a directory component
        try:
            os.makedirs(output_dir, exist_ok=True)
        except Exception as e:
            print(f"Error creating output directory {output_dir}: {e}", flush=True)
            return

    signal.signal(signal.SIGINT, graceful_shutdown)

    if args.pcap:
        run_pcap_mode(args.pcap, args.out, args)
    elif args.live:
        if not args.interface:
            parser.error("--live requires --interface")
        run_live_mode(args.interface, args.out, args)

if __name__ == "__main__":
    main()
