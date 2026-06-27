"""
generate_sample_pcap.py
------------------------
Builds a synthetic packet capture representing a multi-stage intrusion.

Timeline:
  T+0s   .. T+40s    Reconnaissance: port scan
  T+45s  .. T+170s   SSH brute force
  T+175s             Successful login
  T+200s .. T+800s   C2 beaconing every ~60 seconds
  T+820s             Data exfiltration (6MB)
  Throughout         Background noise (DNS + HTTP)
"""

import random
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
import pcap_lib as pl

random.seed(42)

ATTACKER_IP = "203.0.113.50"
VICTIM_IP = "10.0.0.15"
C2_IP = "198.51.100.77"
DNS_SERVER_IP = "10.0.0.1"

ATTACKER_MAC = "02:00:00:00:00:01"
VICTIM_MAC = "02:00:00:00:00:02"
ROUTER_MAC = "02:00:00:00:00:fe"

SCAN_PORTS = [21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 1433, 3306, 3389, 5900, 8080]
OPEN_PORTS = {22, 80, 443}

LEGIT_DOMAINS = ["example.com", "newsfeed.example.net", "cdn.example.org", "mail.example.com"]


def eth_ip_tcp(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b""):
    tcp = pl.build_tcp(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload)
    ip = pl.build_ipv4(src_ip, dst_ip, pl.PROTO_TCP, tcp)
    return pl.build_ethernet(dst_mac, src_mac, ip)


def eth_ip_udp(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, payload):
    udp = pl.build_udp(src_ip, dst_ip, src_port, dst_port, payload)
    ip = pl.build_ipv4(src_ip, dst_ip, pl.PROTO_UDP, udp)
    return pl.build_ethernet(dst_mac, src_mac, ip)


def emit(events, t, packet_bytes):
    events.append((t, packet_bytes))


def gen_port_scan(events, t0):
    t = t0
    for i, port in enumerate(SCAN_PORTS):
        sport = 40000 + i
        seq = random.randint(1, 2**32 - 1)
        emit(events, t, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                    sport, port, seq, 0, pl.TCP_SYN))
        if port in OPEN_PORTS:
            emit(events, t + 0.01, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, ATTACKER_IP,
                                                port, sport, 5000, seq + 1, pl.TCP_SYN | pl.TCP_ACK))
            emit(events, t + 0.02, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                                sport, port, seq + 1, 5001, pl.TCP_RST))
        else:
            emit(events, t + 0.01, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, ATTACKER_IP,
                                                port, sport, 0, seq + 1, pl.TCP_RST | pl.TCP_ACK))
        t += random.uniform(1.0, 3.0)
    return t


def gen_ssh_bruteforce(events, t0, attempts=35):
    t = t0
    for i in range(attempts):
        sport = 41000 + i
        seq_c = random.randint(1, 2**32 - 1)
        seq_s = random.randint(1, 2**32 - 1)
        emit(events, t, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                    sport, 22, seq_c, 0, pl.TCP_SYN))
        emit(events, t + 0.01, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, ATTACKER_IP,
                                            22, sport, seq_s, seq_c + 1, pl.TCP_SYN | pl.TCP_ACK))
        emit(events, t + 0.02, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                            sport, 22, seq_c + 1, seq_s + 1, pl.TCP_ACK))
        emit(events, t + 0.05, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                            sport, 22, seq_c + 1, seq_s + 1, pl.TCP_PSH | pl.TCP_ACK,
                                            b"AUTH_ATTEMPT_FAILED" + bytes([i % 256]) * 8))
        emit(events, t + 0.06, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, ATTACKER_IP,
                                            22, sport, seq_s + 1, seq_c + 30, pl.TCP_RST | pl.TCP_ACK))
        t += random.uniform(2.0, 4.5)
    return t


def gen_successful_login(events, t0):
    sport = 42000
    seq_c = random.randint(1, 2**32 - 1)
    seq_s = random.randint(1, 2**32 - 1)
    t = t0
    emit(events, t, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                sport, 22, seq_c, 0, pl.TCP_SYN))
    emit(events, t + 0.01, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, ATTACKER_IP,
                                        22, sport, seq_s, seq_c + 1, pl.TCP_SYN | pl.TCP_ACK))
    emit(events, t + 0.02, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                        sport, 22, seq_c + 1, seq_s + 1, pl.TCP_ACK))
    emit(events, t + 0.10, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                        sport, 22, seq_c + 1, seq_s + 1, pl.TCP_PSH | pl.TCP_ACK,
                                        b"AUTH_SUCCESS_SESSION_ESTABLISHED"))
    emit(events, t + 1.0, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, ATTACKER_IP,
                                        22, sport, seq_s + 1, seq_c + 34, pl.TCP_FIN | pl.TCP_ACK))
    emit(events, t + 1.01, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, ATTACKER_IP, VICTIM_IP,
                                        sport, 22, seq_c + 34, seq_s + 2, pl.TCP_FIN | pl.TCP_ACK))
    return t + 5


def gen_beaconing(events, t0, rounds=10, interval=60.0, jitter=1.5):
    t = t0
    for i in range(rounds):
        sport = 50000 + i
        seq_c = random.randint(1, 2**32 - 1)
        seq_s = random.randint(1, 2**32 - 1)
        emit(events, t, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                    sport, 443, seq_c, 0, pl.TCP_SYN))
        emit(events, t + 0.05, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, C2_IP, VICTIM_IP,
                                            443, sport, seq_s, seq_c + 1, pl.TCP_SYN | pl.TCP_ACK))
        emit(events, t + 0.10, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                            sport, 443, seq_c + 1, seq_s + 1, pl.TCP_ACK))
        emit(events, t + 0.15, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                            sport, 443, seq_c + 1, seq_s + 1, pl.TCP_PSH | pl.TCP_ACK,
                                            b"BEACON_CHECKIN" + bytes([i % 256]) * 16))
        emit(events, t + 0.20, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, C2_IP, VICTIM_IP,
                                            443, sport, seq_s + 1, seq_c + 31, pl.TCP_PSH | pl.TCP_ACK,
                                            b"ACK_NO_TASK"))
        emit(events, t + 0.25, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                            sport, 443, seq_c + 31, seq_s + 11, pl.TCP_FIN | pl.TCP_ACK))
        emit(events, t + 0.26, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, C2_IP, VICTIM_IP,
                                            443, sport, seq_s + 11, seq_c + 32, pl.TCP_FIN | pl.TCP_ACK))
        t += interval + random.uniform(-jitter, jitter)
    return t


def gen_exfiltration(events, t0, total_bytes=6_000_000, chunk=1400):
    sport = 51000
    seq_c = random.randint(1, 2**32 - 1)
    seq_s = random.randint(1, 2**32 - 1)
    t = t0
    emit(events, t, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                sport, 443, seq_c, 0, pl.TCP_SYN))
    emit(events, t + 0.02, eth_ip_tcp(ATTACKER_MAC, ROUTER_MAC, C2_IP, VICTIM_IP,
                                        443, sport, seq_s, seq_c + 1, pl.TCP_SYN | pl.TCP_ACK))
    emit(events, t + 0.04, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                        sport, 443, seq_c + 1, seq_s + 1, pl.TCP_ACK))
    t += 0.1
    sent = 0
    seq = seq_c + 1
    filler = bytes([0xAB]) * chunk
    while sent < total_bytes:
        this_chunk = filler[:min(chunk, total_bytes - sent)]
        emit(events, t, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                    sport, 443, seq, seq_s + 1, pl.TCP_PSH | pl.TCP_ACK, this_chunk))
        seq += len(this_chunk)
        sent += len(this_chunk)
        t += 0.003
    emit(events, t, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, C2_IP,
                                sport, 443, seq, seq_s + 1, pl.TCP_FIN | pl.TCP_ACK))
    return t + 2


def gen_background_dns_and_http(events, t_start, t_end, rate_seconds=8):
    t = t_start
    txid = 1
    while t < t_end:
        domain = random.choice(LEGIT_DOMAINS)
        q = pl.build_dns_query(txid, domain)
        emit(events, t, eth_ip_udp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, DNS_SERVER_IP, 53000 + (txid % 1000), 53, q))
        fake_ip = f"93.184.216.{random.randint(2,250)}"
        r = pl.build_dns_response(txid, domain, 1, fake_ip)
        emit(events, t + 0.03, eth_ip_udp(ROUTER_MAC, VICTIM_MAC, DNS_SERVER_IP, VICTIM_IP, 53, 53000 + (txid % 1000), r))
        sport = 60000 + (txid % 5000)
        seq_c = random.randint(1, 2**32 - 1)
        seq_s = random.randint(1, 2**32 - 1)
        dst = fake_ip
        emit(events, t + 0.1, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, dst, sport, 443, seq_c, 0, pl.TCP_SYN))
        emit(events, t + 0.12, eth_ip_tcp(ROUTER_MAC, VICTIM_MAC, dst, VICTIM_IP, 443, sport, seq_s, seq_c + 1, pl.TCP_SYN | pl.TCP_ACK))
        emit(events, t + 0.14, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, dst, sport, 443, seq_c + 1, seq_s + 1, pl.TCP_ACK))
        emit(events, t + 0.16, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, dst, sport, 443, seq_c + 1, seq_s + 1, pl.TCP_PSH | pl.TCP_ACK, b"GET / HTTP/1.1 (simulated)"))
        emit(events, t + 0.20, eth_ip_tcp(ROUTER_MAC, VICTIM_MAC, dst, VICTIM_IP, 443, sport, seq_s + 1, seq_c + 28, pl.TCP_FIN | pl.TCP_ACK, b"HTTP/1.1 200 OK (simulated)"))
        emit(events, t + 0.21, eth_ip_tcp(VICTIM_MAC, ROUTER_MAC, VICTIM_IP, dst, sport, 443, seq_c + 28, seq_s + 30, pl.TCP_FIN | pl.TCP_ACK))
        txid += 1
        t += rate_seconds + random.uniform(-2, 2)


def build_scenario():
    events = []
    t = 5.0
    t = gen_port_scan(events, t) + 5
    t = gen_ssh_bruteforce(events, t) + 5
    t = gen_successful_login(events, t) + 25
    t = gen_beaconing(events, t, rounds=10, interval=60.0) + 20
    t_exfil_end = gen_exfiltration(events, t)
    gen_background_dns_and_http(events, 0.5, t_exfil_end + 10)
    events.sort(key=lambda e: e[0])
    return events


def main(out_path):
    events = build_scenario()
    with open(out_path, "wb") as f:
        pl.write_pcap_global_header(f)
        for ts, pkt in events:
            pl.write_pcap_packet(f, ts, pkt)
    print(f"Wrote {len(events)} packets to {out_path}")
    print(f"Capture duration: {events[-1][0] - events[0][0]:.1f} seconds")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "../data/sample_intrusion.pcap"
    main(out)