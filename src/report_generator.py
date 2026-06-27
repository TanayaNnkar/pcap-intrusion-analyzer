"""
report_generator.py
--------------------
Turns findings.json into a human-readable Markdown forensic report.
"""

import json
import sys
import os
from datetime import datetime, timezone


def fmt_ts(epoch_seconds):
    m, s = divmod(int(epoch_seconds), 60)
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def build_timeline(findings):
    events = []
    for f in findings["port_scans"]:
        events.append((f["window_start"], f["window_end"],
                        f"Reconnaissance: {f['source_ip']} probed {f['distinct_ports_probed']} ports on "
                        f"{', '.join(f['victim_ips'])}"))
    for f in findings["brute_force"]:
        events.append((f["window_start"], f["window_end"],
                        f"Brute force: {f['source_ip']} made {f['attempt_count']} {f['service']} "
                        f"attempts against {f['target_ip']}:{f['target_port']}"))
    for f in findings["beaconing"]:
        events.append((f["window_start"], f["window_end"],
                        f"C2 beaconing: {f['source_ip']} -> {f['destination_ip']}:{f['destination_port']}, "
                        f"{f['connection_count']} check-ins, mean interval {f['mean_interval_seconds']}s "
                        f"(CV={f['coefficient_of_variation']})"))
    for f in findings["exfiltration"]:
        events.append((f["window_start"], f["window_end"],
                        f"Exfiltration: {f['source_ip']} sent {f['total_megabytes']} MB to "
                        f"{f['destination_ip']}:{f['destination_port']} in {f['duration_seconds']}s "
                        f"({f['throughput_mbps']} Mbps)"))
    events.sort(key=lambda e: e[0])
    return events


PORT_FIELD_NAMES = {"target_port", "destination_port", "dst_port"}


def collect_iocs(findings):
    ips, ports = set(), set()
    for category in ("port_scans", "brute_force", "beaconing", "exfiltration"):
        for f in findings[category]:
            for k, v in f.items():
                if k.endswith("_ip"):
                    ips.add(v)
                if k.endswith("_ips"):
                    ips.update(v)
                if k in PORT_FIELD_NAMES and isinstance(v, int):
                    ports.add(v)
            if "ports_sample" in f:
                ports.update(f["ports_sample"])
    return sorted(ips), sorted(ports)


def severity_summary(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for category in ("port_scans", "brute_force", "beaconing", "exfiltration"):
        for f in findings[category]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def generate_report(findings_path, out_path):
    with open(findings_path) as f:
        findings = json.load(f)

    timeline = build_timeline(findings)
    iocs_ips, iocs_ports = collect_iocs(findings)
    sev = severity_summary(findings)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = []
    lines.append("# Network Intrusion Forensic Report\n")
    lines.append(f"**Evidence file:** `{findings['pcap_file']}`  ")
    lines.append(f"**Total packets analyzed:** {findings['total_packets']:,}  ")
    lines.append(f"**Capture duration:** {fmt_ts(findings['capture_end'] - findings['capture_start'])}  ")
    lines.append(f"**Report generated:** {generated_at}  ")
    lines.append("**Analyst:** Automated detection pipeline\n")

    lines.append("## Executive Summary\n")
    total = sum(len(findings[c]) for c in ("port_scans", "brute_force", "beaconing", "exfiltration"))
    lines.append(
        f"Automated analysis identified **{total} findings** "
        f"({sev['critical']} critical, {sev['high']} high, {sev['medium']} medium). "
        f"The pattern — reconnaissance, credential brute forcing, periodic outbound check-ins, "
        f"and a large outbound transfer — is consistent with a multi-stage intrusion: "
        f"initial access via brute force, C2 establishment, and data exfiltration.\n"
    )

    lines.append("## Reconstructed Timeline\n")
    lines.append("| Time (capture-relative) | Event |")
    lines.append("|---|---|")
    for start, end, desc in timeline:
        lines.append(f"| {fmt_ts(start)} – {fmt_ts(end)} | {desc} |")
    lines.append("")

    lines.append("## Detailed Findings\n")

    if findings["port_scans"]:
        lines.append("### 1. Network Reconnaissance (Port Scanning)")
        for f in findings["port_scans"]:
            lines.append(f"- **Source:** `{f['source_ip']}` → **Target(s):** `{', '.join(f['victim_ips'])}`")
            lines.append(f"  - Probed **{f['distinct_ports_probed']} distinct ports** within "
                          f"{fmt_ts(f['window_end'] - f['window_start'])}")
            lines.append(f"  - Sample ports: {', '.join(str(p) for p in f['ports_sample'])}")
            lines.append(f"  - MITRE ATT&CK: `{f['mitre_technique']}`")
        lines.append("")

    if findings["brute_force"]:
        lines.append("### 2. Credential Brute Forcing")
        for f in findings["brute_force"]:
            lines.append(f"- **Source:** `{f['source_ip']}` → **Target:** `{f['target_ip']}:{f['target_port']}` ({f['service']})")
            lines.append(f"  - **{f['attempt_count']} attempts** over {f['duration_seconds']}s "
                          f"(avg {f['avg_interval_seconds']}s between attempts)")
            lines.append(f"  - MITRE ATT&CK: `{f['mitre_technique']}`")
        lines.append("")

    if findings["beaconing"]:
        lines.append("### 3. Command-and-Control Beaconing")
        for f in findings["beaconing"]:
            lines.append(f"- **Internal host:** `{f['source_ip']}` → **Suspected C2:** `{f['destination_ip']}:{f['destination_port']}`")
            lines.append(f"  - **{f['connection_count']} check-ins**, mean interval **{f['mean_interval_seconds']}s**, "
                          f"CV **{f['coefficient_of_variation']}**")
            lines.append(f"  - MITRE ATT&CK: `{f['mitre_technique']}`")
        lines.append("")

    if findings["exfiltration"]:
        lines.append("### 4. Data Exfiltration")
        for f in findings["exfiltration"]:
            lines.append(f"- **Source:** `{f['source_ip']}` → **Destination:** `{f['destination_ip']}:{f['destination_port']}`")
            lines.append(f"  - **{f['total_megabytes']} MB** in **{f['duration_seconds']}s** "
                          f"({f['throughput_mbps']} Mbps, {f['packet_count']} packets)")
            lines.append(f"  - MITRE ATT&CK: `{f['mitre_technique']}`")
        lines.append("")

    lines.append("## Indicators of Compromise (IOCs)\n")
    lines.append("**IP addresses:**")
    for ip in iocs_ips:
        lines.append(f"- `{ip}`")
    lines.append("\n**Ports/services:**")
    lines.append(", ".join(f"`{p}`" for p in iocs_ports) + "\n")

    lines.append("## MITRE ATT&CK Mapping\n")
    lines.append("| Stage | Technique ID | Technique Name |")
    lines.append("|---|---|---|")
    seen = set()
    for cat, stage in [("port_scans", "Reconnaissance"), ("brute_force", "Initial Access"),
                        ("beaconing", "Command and Control"), ("exfiltration", "Exfiltration")]:
        for f in findings[cat]:
            tid = f["mitre_technique"]
            if tid not in seen:
                seen.add(tid)
                code, name = tid.split(" - ", 1)
                lines.append(f"| {stage} | {code} | {name} |")
    lines.append("")

    lines.append("## Recommendations\n")
    lines.append("1. **Block** the identified external IPs at the perimeter.")
    lines.append("2. **Isolate** the affected internal host to halt C2 and exfiltration.")
    lines.append("3. **Reset credentials** for the targeted service and audit for unauthorized access.")
    lines.append("4. **Review logs** for persistence mechanisms on the affected host.")
    lines.append("5. **Tune detection thresholds** against your environment's real baseline.")
    lines.append("6. Preserve the pcap as evidence and maintain chain of custody.\n")

    lines.append("---")
    lines.append("*Generated against a synthetic lab pcap for portfolio purposes. "
                  "All IPs are fictional (RFC 5737 / RFC 1918).*")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return out_path


def main():
    findings_path = sys.argv[1] if len(sys.argv) > 1 else "../reports/findings.json"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "../reports/forensic_report.md"
    print(f"Report written to {generate_report(findings_path, out_path)}")


if __name__ == "__main__":
    main()