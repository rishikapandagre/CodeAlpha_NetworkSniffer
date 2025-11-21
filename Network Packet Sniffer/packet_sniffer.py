#!/usr/bin/env python3
"""
Improved Packet Sniffer & Analyzer (Scapy)
Changes from original:
- Cleaner port display
- Safer payload extraction
- Better formatting
- More robust filter/interface error handling
"""

import argparse
import json
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw, wrpcap

# --- Utilities ---
def ts_now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

def safe_ascii(bytestr, max_len=64):
    if not bytestr:
        return ""
    out = []
    for b in bytestr[:max_len]:
        out.append(chr(b) if 32 <= b <= 126 else '.')
    return ''.join(out)

def to_hex_preview(bytestr, max_len=64):
    return bytestr[:max_len].hex() if bytestr else ""

def get_proto_name(pkt):
    if TCP in pkt: return "TCP"
    if UDP in pkt: return "UDP"
    if ICMP in pkt: return "ICMP"
    if IPv6 in pkt: return "IPv6"
    if IP in pkt:
        return f"IP proto {pkt[IP].proto}"
    return pkt.__class__.__name__

def extract_ports(pkt):
    sport = dport = None
    if TCP in pkt:
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    return sport, dport

# --- Packet Analyzer ---
class PacketAnalyzer:
    def __init__(self, redact_payload=False, max_payload_preview=64, save_pcap=None, export_json=None):
        self.redact_payload = redact_payload
        self.max_preview = max_payload_preview
        self.save_pcap = save_pcap
        self.export_json = export_json
        self.captured = []
        self.summary_list = []

    def analyze(self, pkt):
        if self.save_pcap:
            self.captured.append(pkt)

        ts = ts_now()
        length = len(pkt)
        proto = get_proto_name(pkt)

        # Handle non-IP
        if not (IP in pkt or IPv6 in pkt):
            print(f"{ts}  {proto:<6} len={length}  {pkt.summary()}")
            self.summary_list.append({"timestamp": ts, "proto": proto, "length": length, "info": pkt.summary()})
            print("-" * 80)
            return

        # Extract IPs
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
        else:
            src, dst = pkt[IPv6].src, pkt[IPv6].dst

        # Ports
        sport, dport = extract_ports(pkt)

        # Payload extraction
        payload_bytes = b""
        if Raw in pkt:
            try:
                payload_bytes = bytes(pkt[Raw].load)
            except Exception:
                try:
                    payload_bytes = bytes(pkt[Raw])
                except Exception:
                    payload_bytes = b""

        if self.redact_payload:
            hex_preview = ascii_preview = "<REDACTED>"
        else:
            hex_preview = to_hex_preview(payload_bytes, self.max_preview)
            ascii_preview = safe_ascii(payload_bytes, self.max_preview)

        # Build output
        src_port = f":{sport}" if sport else ""
        dst_port = f":{dport}" if dport else ""

        print(f"{ts}  {src}{src_port} -> {dst}{dst_port}  {proto:<5} len={length}")
        if payload_bytes:
            print(f"    payload (hex):   {hex_preview}")
            print(f"    payload (ascii): {ascii_preview}")
        print("-" * 80)

        self.summary_list.append({
            "timestamp": ts,
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "proto": proto,
            "length": length,
            "payload_hex_preview": None if self.redact_payload else hex_preview,
            "payload_ascii_preview": None if self.redact_payload else ascii_preview,
        })

    def finalize(self):
        if self.save_pcap and self.captured:
            try:
                wrpcap(self.save_pcap, self.captured)
                print(f"[+] Saved {len(self.captured)} packets to {self.save_pcap}")
            except Exception as e:
                print(f"[!] Failed to save pcap: {e}")

        if self.export_json:
            try:
                with open(self.export_json, "w") as f:
                    json.dump(self.summary_list, f, indent=2)
                print(f"[+] Exported JSON summary to {self.export_json}")
            except Exception as e:
                print(f"[!] Failed to write JSON: {e}")

# --- CLI ---
def parse_args():
    p = argparse.ArgumentParser(description="Improved Scapy Packet Sniffer")
    p.add_argument("-i", "--interface", help="Interface to sniff", default=None)
    p.add_argument("-c", "--count", type=int, default=0, help="Packet count (0=unlimited)")
    p.add_argument("-f", "--filter", help="BPF filter", default=None)
    p.add_argument("--save-pcap", help="Save packets to pcap file")
    p.add_argument("--export-json", help="Export JSON summary")
    p.add_argument("--redact-payload", action="store_true", help="Hide payload contents")
    p.add_argument("--max-preview", type=int, default=64, help="Max payload preview bytes")
    return p.parse_args()

def main():
    args = parse_args()
    analyzer = PacketAnalyzer(
        redact_payload=args.redact_payload,
        max_payload_preview=args.max_preview,
        save_pcap=args.save_pcap,
        export_json=args.export_json,
    )

    print("=== Improved Packet Sniffer ===")
    print(f"Start: {ts_now()}")
    if args.interface: print(f"Interface: {args.interface}")
    if args.filter: print(f"Filter: {args.filter}")
    print("Count: " + (str(args.count) if args.count else "unlimited"))

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=analyzer.analyze,
            count=(args.count if args.count > 0 else 0),
            store=False,
        )
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
    except Exception as e:
        print(f"[!] Sniffing error: {e}")
    finally:
        analyzer.finalize()
        print("Done.")

if __name__ == "__main__":
    main()
