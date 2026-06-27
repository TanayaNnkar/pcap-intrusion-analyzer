"""
analyzer.py
-----------
Network forensics detection engine.
Detects: port scans, brute force, C2 beaconing, data exfiltration.
"""

import struct
import socket
import statistics
import json
import csv
import sys
import os
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))
import pcap_lib as pl


def is_internal(ip):
    parts = [int(x) for x in ip.split(".")]
    if parts[0] == 10:
        return True
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    if parts[0] == 192 and parts[1] == 168:
        return True
    return False


class Packet:
    __slots__ = ("ts", "src_ip", "dst_ip", "proto", "src_port", "dst_port",
                 "flags", "payload_len")

    def __init__(self, ts, src_ip, dst_ip, proto, src_port, dst_port, flags, payload_len):
        self.ts = ts
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.proto = proto
        self.src_port = src_port
        self.dst_port = dst_port
        self.flags = flags
        self.payload_len = payload_len


def parse_packets(pcap_path):
    packets = []
    for ts, raw in pl.read_pcap(pcap_path):
        if len(raw) < 14:
            continue
        eth_type = struct.unpack("!H", raw[12:14])[0]
        if eth_type != pl.ETHERTYPE_IPV4:
            continue
        ip_hdr = raw[14:34]
        if len(ip_hdr) < 20:
            continue
        ver_ihl = ip_hdr[0]
        ihl = (ver_ihl & 0x0F) * 4
        total_len = struct.unpack("!H", ip_hdr[2:4])[0]
        proto = ip_hdr[9]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])
        ip_payload = raw[14 + ihl: 14 + total_len]

        if proto == pl.PROTO_TCP and len(ip_payload) >= 20:
            src_port, dst_port = struct.unpack("!HH", ip_payload[0:4])
            data_offset = (ip_payload[12] >> 4) * 4
            flags = ip_payload[13]
            payload_len = max(0, len(ip_payload) - data_offset)
            packets.append(Packet(ts, src_ip, dst_ip, "TCP", src_port, dst_port, flags, payload_len))
        elif proto == pl.PROTO_UDP and len(ip_payload) >= 8:
            src_port, dst_port = struct.unpack("!HH", ip_payload[0:4])
            payload_len = max(0, len(ip_payload) - 8)
            packets.append(Packet(ts, src_ip, dst_ip, "UDP", src_port, dst_port, 0, payload_len))
    return packets


# ---- DETECTION 1: PORT SCAN ----

def detect_port_scans(packets, window_seconds=60, min_ports=8):
    syns = [p for p in packets if p.proto == "TCP" and (p.flags & pl.TCP_SYN) and not (p.flags & pl.TCP_ACK)]
    by_src = defaultdict(list)
    for p in syns:
        by_src[p.src_ip].append(p)

    findings = []
    for src_ip, plist in by_src.items():
        plist.sort(key=lambda p: p.ts)
        start = 0
        seen_targets = {}
        for end in range(len(plist)):
            while plist[end].ts - plist[start].ts > window_seconds:
                start += 1
            window_pkts = plist[start:end + 1]
            targets = set((p.dst_ip, p.dst_port) for p in window_pkts)
            if len(targets) >= min_ports:
                if src_ip not in seen_targets or len(targets) > seen_targets[src_ip]["count"]:
                    seen_targets[src_ip] = {
                        "count": len(targets),
                        "ports": sorted(set(p.dst_port for p in window_pkts)),
                        "victims": sorted(set(p.dst_ip for p in window_pkts)),
                        "start": window_pkts[0].ts,
                        "end": window_pkts[-1].ts,
                    }
        for src, info in seen_targets.items():
            findings.append({
                "type": "port_scan",
                "source_ip": src,
                "victim_ips": info["victims"],
                "distinct_ports_probed": info["count"],
                "ports_sample": info["ports"][:15],
                "window_start": info["start"],
                "window_end": info["end"],
                "severity": "medium",
                "mitre_technique": "T1046 - Network Service Discovery",
            })
    return findings


# ---- DETECTION 2: BRUTE FORCE ----

SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL"}


def detect_brute_force(packets, window_seconds=300, min_attempts=10):
    syns = [p for p in packets if p.proto == "TCP" and (p.flags & pl.TCP_SYN) and not (p.flags & pl.TCP_ACK)
            and p.dst_port in SENSITIVE_PORTS]
    by_pair = defaultdict(list)
    for p in syns:
        by_pair[(p.src_ip, p.dst_ip, p.dst_port)].append(p.ts)

    findings = []
    for (src, dst, port), times in by_pair.items():
        times.sort()
        if len(times) >= min_attempts and (times[-1] - times[0]) <= window_seconds:
            intervals = [times[i + 1] - times[i] for i in range(len(times) - 1)]
            findings.append({
                "type": "brute_force",
                "source_ip": src,
                "target_ip": dst,
                "target_port": port,
                "service": SENSITIVE_PORTS[port],
                "attempt_count": len(times),
                "duration_seconds": round(times[-1] - times[0], 1),
                "avg_interval_seconds": round(statistics.mean(intervals), 2) if intervals else None,
                "window_start": times[0],
                "window_end": times[-1],
                "severity": "high",
                "mitre_technique": "T1110 - Brute Force",
            })
    return findings


# ---- DETECTION 3: C2 BEACONING ----

def detect_beaconing(packets, min_connections=5, max_cv=0.15, min_interval=5.0):
    syns = [p for p in packets if p.proto == "TCP" and (p.flags & pl.TCP_SYN) and not (p.flags & pl.TCP_ACK)]
    by_pair = defaultdict(list)
    for p in syns:
        by_pair[(p.src_ip, p.dst_ip, p.dst_port)].append(p.ts)

    findings = []
    for (src, dst, port), times in by_pair.items():
        times.sort()
        if len(times) < min_connections:
            continue
        intervals = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        if not intervals or statistics.mean(intervals) < min_interval:
            continue
        mean_iv = statistics.mean(intervals)
        stdev_iv = statistics.stdev(intervals) if len(intervals) > 1 else 0
        cv = stdev_iv / mean_iv if mean_iv else 1
        if cv <= max_cv:
            findings.append({
                "type": "beaconing",
                "source_ip": src,
                "destination_ip": dst,
                "destination_port": port,
                "connection_count": len(times),
                "mean_interval_seconds": round(mean_iv, 2),
                "stdev_interval_seconds": round(stdev_iv, 2),
                "coefficient_of_variation": round(cv, 3),
                "window_start": times[0],
                "window_end": times[-1],
                "severity": "high",
                "mitre_technique": "T1071 - Application Layer Protocol (C2)",
            })
    return findings


# ---- DETECTION 4: DATA EXFILTRATION ----

def detect_exfiltration(packets, min_bytes=2_000_000, window_seconds=120):
    # Sliding window - so a dense burst isn't diluted by sparse traffic
    # to the same destination elsewhere in the capture
    outbound = [p for p in packets if p.proto == "TCP" and is_internal(p.src_ip)
                and not is_internal(p.dst_ip) and p.payload_len > 0]
    by_pair = defaultdict(list)
    for p in outbound:
        by_pair[(p.src_ip, p.dst_ip, p.dst_port)].append(p)

    findings = []
    for (src, dst, port), plist in by_pair.items():
        plist.sort(key=lambda p: p.ts)
        start = 0
        best = None
        running_bytes = 0
        for end in range(len(plist)):
            running_bytes += plist[end].payload_len
            while plist[end].ts - plist[start].ts > window_seconds:
                running_bytes -= plist[start].payload_len
                start += 1
            if running_bytes >= min_bytes:
                window_pkts = plist[start:end + 1]
                if best is None or running_bytes > best["bytes"]:
                    best = {
                        "bytes": running_bytes,
                        "packets": window_pkts,
                        "start": window_pkts[0].ts,
                        "end": window_pkts[-1].ts,
                    }
        if best:
            duration = max(best["end"] - best["start"], 0.001)
            findings.append({
                "type": "exfiltration",
                "source_ip": src,
                "destination_ip": dst,
                "destination_port": port,
                "total_bytes": best["bytes"],
                "total_megabytes": round(best["bytes"] / 1_000_000, 2),
                "packet_count": len(best["packets"]),
                "duration_seconds": round(duration, 2),
                "throughput_mbps": round((best["bytes"] * 8 / 1_000_000) / duration, 2),
                "window_start": best["start"],
                "window_end": best["end"],
                "severity": "critical",
                "mitre_technique": "T1041 - Exfiltration Over C2 Channel",
            })
    return findings


def export_flows_csv(packets, out_path):
    with open(out_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src_ip", "dst_ip", "proto", "src_port", "dst_port", "flags", "payload_len"])
        for p in packets:
            writer.writerow([f"{p.ts:.6f}", p.src_ip, p.dst_ip, p.proto, p.src_port, p.dst_port, p.flags, p.payload_len])


def run_analysis(pcap_path):
    packets = parse_packets(pcap_path)
    return {
        "pcap_file": os.path.basename(pcap_path),
        "total_packets": len(packets),
        "capture_start": packets[0].ts if packets else None,
        "capture_end": packets[-1].ts if packets else None,
        "port_scans": detect_port_scans(packets),
        "brute_force": detect_brute_force(packets),
        "beaconing": detect_beaconing(packets),
        "exfiltration": detect_exfiltration(packets),
    }, packets


def main():
    pcap_path = sys.argv[1] if len(sys.argv) > 1 else "../data/sample_intrusion.pcap"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "../reports"
    os.makedirs(out_dir, exist_ok=True)

    findings, packets = run_analysis(pcap_path)

    with open(os.path.join(out_dir, "findings.json"), "w") as f:
        json.dump(findings, f, indent=2)
    export_flows_csv(packets, os.path.join(out_dir, "flows.csv"))

    print(f"Parsed {findings['total_packets']} packets")
    print(f"  Port scans detected:     {len(findings['port_scans'])}")
    print(f"  Brute force detected:    {len(findings['brute_force'])}")
    print(f"  Beaconing detected:      {len(findings['beaconing'])}")
    print(f"  Exfiltration detected:   {len(findings['exfiltration'])}")


if __name__ == "__main__":
    main()