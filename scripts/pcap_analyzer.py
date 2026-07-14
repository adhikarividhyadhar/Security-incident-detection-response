#!/usr/bin/env python3
"""
pcap_analyzer.py

Lightweight Wireshark/tshark-style triage for a .pcap or .pcapng file, aimed
at surfacing suspicious network behavior without manually clicking through
Wireshark: top talkers, unusual destination ports, and repetitive/beacon-like
connection patterns.

Requires: pip install pyshark   (pyshark wraps tshark, so Wireshark/tshark
must also be installed on the host: apt install tshark)

Usage:
    python pcap_analyzer.py capture.pcap
"""

import sys
from collections import Counter, defaultdict

COMMON_PORTS = {80, 443, 53, 22, 25, 110, 143, 993, 995, 3389}


def main():
    if len(sys.argv) != 2:
        sys.exit(f"Usage: python {sys.argv[0]} <capture.pcap>")

    try:
        import pyshark
    except ImportError:
        sys.exit("This script requires: pip install pyshark  (and tshark installed)")

    path = sys.argv[1]
    cap = pyshark.FileCapture(path, keep_packets=False)

    talkers = Counter()
    dest_ports = Counter()
    conn_timestamps = defaultdict(list)
    dns_queries = Counter()
    unusual_port_hits = []

    for pkt in cap:
        try:
            src = pkt.ip.src
            dst = pkt.ip.dst
            talkers[src] += 1
            talkers[dst] += 1
        except AttributeError:
            continue

        if hasattr(pkt, "tcp"):
            try:
                dport = int(pkt.tcp.dstport)
                dest_ports[dport] += 1
                conn_timestamps[(src, dst, dport)].append(float(pkt.sniff_timestamp))
                if dport not in COMMON_PORTS:
                    unusual_port_hits.append((src, dst, dport))
            except (AttributeError, ValueError):
                pass

        if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name"):
            dns_queries[pkt.dns.qry_name] += 1

    cap.close()

    print("=== Top talkers (by packet count) ===")
    for host, count in talkers.most_common(10):
        print(f"  {host:20s} {count}")

    print("\n=== Top destination ports ===")
    for port, count in dest_ports.most_common(10):
        flag = "" if port in COMMON_PORTS else "  <-- uncommon"
        print(f"  {port:6d} {count:6d}{flag}")

    print("\n=== Connections to uncommon ports (review manually) ===")
    seen = set()
    for src, dst, dport in unusual_port_hits:
        key = (src, dst, dport)
        if key not in seen:
            seen.add(key)
            print(f"  {src} -> {dst}:{dport}")

    print("\n=== Possible beaconing (regular interval, >=10 connections) ===")
    for (src, dst, dport), timestamps in conn_timestamps.items():
        if len(timestamps) < 10:
            continue
        timestamps.sort()
        deltas = [t2 - t1 for t1, t2 in zip(timestamps, timestamps[1:])]
        if not deltas:
            continue
        avg = sum(deltas) / len(deltas)
        variance = sum((d - avg) ** 2 for d in deltas) / len(deltas)
        stdev = variance ** 0.5
        if avg > 0 and stdev / avg < 0.15:  # low jitter relative to interval
            print(
                f"  {src} -> {dst}:{dport}  interval~{avg:.1f}s  "
                f"jitter~{stdev:.1f}s  count={len(timestamps)}"
            )

    print("\n=== Top DNS queries ===")
    for name, count in dns_queries.most_common(10):
        print(f"  {name:40s} {count}")


if __name__ == "__main__":
    main()
