"""
pcap_lib.py
-----------
A minimal, dependency-free library for writing and reading classic
libpcap (.pcap) files, plus byte-level builders for Ethernet, IPv4,
TCP, UDP, and DNS headers.
"""

import struct
import socket

# --------------------------------------------------------------------------
# PCAP FILE FORMAT
# --------------------------------------------------------------------------

PCAP_MAGIC = 0xa1b2c3d4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
LINKTYPE_ETHERNET = 1


def write_pcap_global_header(f):
    f.write(struct.pack(
        "<IHHiIII",
        PCAP_MAGIC,
        PCAP_VERSION_MAJOR,
        PCAP_VERSION_MINOR,
        0,
        0,
        65535,
        LINKTYPE_ETHERNET,
    ))


def write_pcap_packet(f, timestamp, packet_bytes):
    ts_sec = int(timestamp)
    ts_usec = int((timestamp - ts_sec) * 1_000_000)
    length = len(packet_bytes)
    f.write(struct.pack("<IIII", ts_sec, ts_usec, length, length))
    f.write(packet_bytes)


def read_pcap(path):
    """Yields (timestamp, packet_bytes) tuples from a pcap file."""
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            return
        magic = struct.unpack("<I", header[:4])[0]
        if magic != PCAP_MAGIC:
            raise ValueError("Not a little-endian classic pcap file")
        while True:
            rec_header = f.read(16)
            if len(rec_header) < 16:
                break
            ts_sec, ts_usec, caplen, _origlen = struct.unpack("<IIII", rec_header)
            data = f.read(caplen)
            if len(data) < caplen:
                break
            yield ts_sec + ts_usec / 1_000_000, data


# --------------------------------------------------------------------------
# CHECKSUM HELPER
# --------------------------------------------------------------------------

def checksum16(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return ~total & 0xffff


# --------------------------------------------------------------------------
# ETHERNET
# --------------------------------------------------------------------------

ETHERTYPE_IPV4 = 0x0800


def mac_to_bytes(mac_str):
    return bytes.fromhex(mac_str.replace(":", ""))


def build_ethernet(dst_mac, src_mac, payload, ethertype=ETHERTYPE_IPV4):
    return mac_to_bytes(dst_mac) + mac_to_bytes(src_mac) + struct.pack("!H", ethertype) + payload


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------

PROTO_TCP = 6
PROTO_UDP = 17

_ip_id_counter = [1000]


def build_ipv4(src_ip, dst_ip, proto, payload, ttl=64, ip_id=None):
    if ip_id is None:
        _ip_id_counter[0] += 1
        ip_id = _ip_id_counter[0]
    version_ihl = (4 << 4) | 5
    total_len = 20 + len(payload)
    flags_frag = 0
    header_no_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, ip_id, flags_frag,
        ttl, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    csum = checksum16(header_no_checksum)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, ip_id, flags_frag,
        ttl, proto, csum,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return header + payload


# --------------------------------------------------------------------------
# TCP
# --------------------------------------------------------------------------

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def _tcp_pseudo_header(src_ip, dst_ip, tcp_segment_len):
    return struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        0, PROTO_TCP, tcp_segment_len,
    )


def build_tcp(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"", window=8192):
    data_offset = (5 << 4)
    header_no_checksum = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port, seq, ack,
        data_offset, flags, window, 0, 0,
    )
    segment = header_no_checksum + payload
    pseudo = _tcp_pseudo_header(src_ip, dst_ip, len(segment))
    csum = checksum16(pseudo + segment)
    header = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port, seq, ack,
        data_offset, flags, window, csum, 0,
    )
    return header + payload


# --------------------------------------------------------------------------
# UDP
# --------------------------------------------------------------------------

def build_udp(src_ip, dst_ip, src_port, dst_port, payload):
    length = 8 + len(payload)
    header_no_checksum = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        0, PROTO_UDP, length,
    )
    csum = checksum16(pseudo + header_no_checksum + payload)
    if csum == 0:
        csum = 0xffff
    header = struct.pack("!HHHH", src_port, dst_port, length, csum)
    return header + payload


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def build_dns_query(txid, domain, qtype=1):
    flags = 0x0100
    qname = b"".join(
        struct.pack("!B", len(part)) + part.encode() for part in domain.split(".")
    ) + b"\x00"
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", qtype, 1)
    return header + question


def build_dns_response(txid, domain, qtype, answer_ip, ttl=300):
    flags = 0x8180
    qname = b"".join(
        struct.pack("!B", len(part)) + part.encode() for part in domain.split(".")
    ) + b"\x00"
    header = struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0)
    question = qname + struct.pack("!HH", qtype, 1)
    answer = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", qtype, 1, ttl, 4)
        + socket.inet_aton(answer_ip)
    )
    return header + question + answer