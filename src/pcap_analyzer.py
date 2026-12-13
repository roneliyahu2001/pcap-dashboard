"""
pcap_analyzer.py - extracts structured data from a PCAP / PCAPNG file.

Everything the dashboard (and the AI) knows about the capture comes from
this module. Raw packets are read with Scapy and all the analysis on top of
them is done here:

  * a per-frame summary table (frame number, time, addresses, ports, protocol, length)
  * full per-packet layer & field inspection + raw hex/ASCII dump (Wireshark-style)
  * TCP stream reassembly, separately for each direction (handles out-of-order & retransmissions)
  * HTTP/1.x request / response parsing, body decompression and request <-> response matching
  * TLS record inspection and ClientHello SNI extraction (shows what HTTPS still reveals)
  * DNS query / response extraction

Frame numbers start at 1, exactly like in Wireshark, so every value shown in
the dashboard can be checked against the original capture.

Public API:
    analyze_pcap(path)          -> CaptureAnalysis
    transaction_row(tx)         -> flat dict for tables / AI context
    decode_body(msg)            -> HTTP body with gzip / deflate removed
    fmt_time(epoch)             -> human readable timestamp
    is_probably_binary(data)    -> True if bytes are binary/encrypted/compressed
    clean_ascii(data)           -> strictly printable ASCII view (no gibberish)
    format_hex_dump(data)       -> Wireshark-style Hex + ASCII dump
    describe_tls_payload(data)  -> human-readable TLS record descriptions
"""

from __future__ import annotations

import gzip
import zlib
from dataclasses import dataclass, field
from datetime import datetime

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether, IPv6, PcapReader

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

# An HTTP request always starts with one of these method names.
HTTP_METHODS = (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS",
                b"PATCH", b"CONNECT", b"TRACE")
HTTP_RESPONSE_PREFIX = b"HTTP/"          # an HTTP response starts with "HTTP/1.1 200 OK"
HEADER_TERMINATOR = b"\r\n\r\n"          # empty line that ends the HTTP headers

TCP_FLAG_SYN = 0x02
TCP_FLAG_ACK = 0x10
SEQ_MODULO = 2 ** 32                     # TCP sequence numbers are 32-bit and wrap around

TLS_CONTENT_TYPES = (20, 21, 22, 23)     # ChangeCipherSpec, Alert, Handshake, ApplicationData
TLS_HANDSHAKE = 22                       # TLS record content type "Handshake"
TLS_CLIENT_HELLO = 1                     # handshake message type "ClientHello"
TLS_EXT_SERVER_NAME = 0                  # extension number of server_name (SNI)

DNS_TYPE_A, DNS_TYPE_AAAA = 1, 28        # IPv4 / IPv6 address records
ICMPV6_NEXT_HEADER = 58                  # value of the IPv6 "next header" field for ICMPv6

# Well-known UDP ports used to name the protocol of a datagram.
PORT_MDNS, PORT_QUIC, PORT_SSDP = 5353, 443, 1900
PORTS_DHCP = (67, 68)

# Human-readable protocol lookup tables for the Packet Inspector.
ETHER_TYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}
IP_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
ICMP_TYPES = {
    0: "Echo Reply (Ping)",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request (Ping)",
    11: "Time Exceeded",
}
DNS_RCODES = {
    0: "No Error (0)",
    1: "Format Error (1)",
    2: "Server Failure (2)",
    3: "Non-Existent Domain / NXDOMAIN (3)",
    4: "Not Implemented (4)",
    5: "Query Refused (5)",
}
DNS_QTYPES = {
    1: "A (IPv4 address)",
    2: "NS (Name Server)",
    5: "CNAME (Canonical Name)",
    6: "SOA",
    12: "PTR (Pointer)",
    15: "MX (Mail Exchange)",
    16: "TXT",
    28: "AAAA (IPv6 address)",
    33: "SRV",
    65: "HTTPS",
}
TLS_CONTENT_NAMES = {
    20: "ChangeCipherSpec (20)",
    21: "Alert (21)",
    22: "Handshake (22)",
    23: "Application Data (23)",
}
TLS_VERSIONS = {
    (3, 0): "SSL 3.0 (0x0300)",
    (3, 1): "TLS 1.0 (0x0301)",
    (3, 2): "TLS 1.1 (0x0302)",
    (3, 3): "TLS 1.2 / 1.3 (0x0303)",
}
TLS_HANDSHAKE_NAMES = {
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    8: "EncryptedExtensions",
    11: "Certificate",
    12: "ServerKeyExchange",
    13: "CertificateRequest",
    14: "ServerHelloDone",
    15: "CertificateVerify",
    16: "ClientKeyExchange",
    20: "Finished",
}
TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------

@dataclass
class Segment:
    """One TCP segment that carried payload bytes."""
    seq: int                         # TCP sequence number of the first payload byte
    payload: bytes
    frame: int                       # Wireshark frame number
    time: float                      # capture time (epoch seconds)


@dataclass
class HttpMessage:
    """A single parsed HTTP request or response."""
    is_request: bool
    start_line: str                  # e.g. "GET /index.html HTTP/1.1" or "HTTP/1.1 200 OK"
    headers: dict[str, str]          # header names lower-cased
    raw_headers: str                 # start line + headers exactly as sent
    body: bytes
    first_frame: int = 0             # frame with the first byte of the message
    last_frame: int = 0              # frame that completed the message (= Wireshark's HTTP frame)
    last_time: float = 0.0           # capture time of last_frame
    frames: list[int] = field(default_factory=list)   # every frame that carried bytes of this message
    # request-only fields
    method: str = ""
    uri: str = ""
    # shared
    version: str = ""
    # response-only fields
    status_code: int | None = None
    reason: str = ""


@dataclass
class HttpTransaction:
    """A request together with the response that answered it (if any)."""
    tx_id: int
    stream_id: int
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    request: HttpMessage
    response: HttpMessage | None = None

    @property
    def response_time(self) -> float | None:
        """Seconds between the request frame and the response frame (like http.time)."""
        if self.response is None:
            return None
        return self.response.last_time - self.request.last_time


@dataclass
class TcpStream:
    """A TCP connection (both directions)."""
    stream_id: int                   # same numbering idea as Wireshark's tcp.stream
    client: tuple[str, int]          # (ip, port) of the side that opened the connection
    server: tuple[str, int]
    frames: list[int] = field(default_factory=list)
    # payload-carrying segments, per direction: client->server and server->client
    segments: dict[str, list[Segment]] = field(default_factory=lambda: {"c2s": [], "s2c": []})
    total_bytes: int = 0             # sum of frame lengths (headers included)
    start_time: float = 0.0
    end_time: float = 0.0
    client_isn: int | None = None    # initial sequence number of client->server
    server_isn: int | None = None    # initial sequence number of server->client


@dataclass
class CaptureAnalysis:
    """Everything extracted from one capture file."""
    file_name: str
    packets: list[dict]              # one record per frame, see _packet_record()
    streams: dict[int, TcpStream]
    transactions: list[HttpTransaction]
    tls_hellos: list[dict]           # one entry per TLS ClientHello that carried an SNI
    dns_queries: list[dict]          # DNS queries and responses
    packet_details: dict[int, dict] = field(default_factory=dict)  # frame_no -> full layer details

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def start_time(self) -> float | None:
        """Capture time of the first frame (None for an empty capture)."""
        return self.packets[0]["time"] if self.packets else None

    @property
    def end_time(self) -> float | None:
        """Capture time of the last frame (None for an empty capture)."""
        return self.packets[-1]["time"] if self.packets else None

    @property
    def duration(self) -> float:
        """Seconds between the first and the last frame."""
        if not self.packets:
            return 0.0
        return self.end_time - self.start_time

    def frame(self, number: int) -> dict | None:
        """Return the summary packet record for a Wireshark frame number (1-based)."""
        if 1 <= number <= len(self.packets):
            return self.packets[number - 1]
        return None

    def frame_details(self, number: int) -> dict | None:
        """Return the full layer-by-layer inspection details for a frame number (1-based)."""
        return self.packet_details.get(number)


# --------------------------------------------------------------------------
# Binary / Hex / Text formatting helpers (prevent gibberish in UI)
# --------------------------------------------------------------------------

def is_probably_binary(data: bytes) -> bool:
    """
    Return True if `data` looks like binary / encrypted / compressed bytes
    rather than human-readable text (UTF-8 or ASCII).
    """
    if not data:
        return False
    sample = data[:2048]
    if b"\x00" in sample:
        return True
    try:
        text = sample.decode("utf-8")
        # Valid UTF-8: check that it doesn't contain lots of raw control characters.
        ctrl = sum(1 for ch in text if (ord(ch) < 32 and ch not in "\r\n\t") or (0x7F <= ord(ch) <= 0x9F))
        if ctrl / max(len(text), 1) < 0.02:
            return False
    except UnicodeDecodeError:
        pass
    printable_ascii = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable_ascii / len(sample)) < 0.80


def clean_ascii(data: bytes, max_chars: int | None = None) -> str:
    """
    Convert bytes to strictly printable ASCII (0x20..0x7E plus tab/CR/LF),
    replacing every non-ASCII or control byte with '.'.

    Unlike `data.decode('utf-8', 'replace')`, this never emits '\\ufffd' (replacement
    diamond) or random multi-byte Unicode characters on binary data.
    """
    view = data[:max_chars] if max_chars is not None else data
    out = "".join(chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "." for b in view)
    if max_chars is not None and len(data) > max_chars:
        out += f"\n... ({len(data) - max_chars} more bytes)"
    return out


def format_hex_dump(data: bytes, max_bytes: int = 2048) -> str:
    """
    Format raw bytes as a classic Wireshark Hex + ASCII dump (16 bytes per row):
        0000  47 45 54 20 2f 66 6f 72  6d 73 2f 70 6f 73 74 20   GET /forms/post
    """
    if not data:
        return "(empty)"
    view = data[:max_bytes]
    lines = []
    for offset in range(0, len(view), 16):
        chunk = view[offset:offset + 16]
        left_hex = " ".join(f"{b:02x}" for b in chunk[:8])
        right_hex = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_col = f"{left_hex:<23}  {right_hex:<23}" if right_hex else f"{left_hex:<48}"
        ascii_col = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_col}   {ascii_col}")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes not shown; total {len(data)} bytes)")
    return "\n".join(lines)


def describe_tls_payload(payload: bytes) -> list[dict]:
    """
    Parse TLS record headers inside a TCP payload and return a list of
    human-readable record descriptions.
    """
    records = []
    pos = 0
    while pos + 5 <= len(payload):
        content_type = payload[pos]
        major, minor = payload[pos + 1], payload[pos + 2]
        rec_len = int.from_bytes(payload[pos + 3:pos + 5], "big")
        if content_type not in TLS_CONTENT_TYPES or major != 3 or rec_len > 16640:
            break
        body = payload[pos + 5:pos + 5 + rec_len]
        type_name = TLS_CONTENT_NAMES.get(content_type, f"Type {content_type}")
        ver_name = TLS_VERSIONS.get((major, minor), f"0x{major:02x}{minor:02x}")
        summary = f"{ver_name} — {type_name} ({rec_len} bytes)"

        if content_type == TLS_HANDSHAKE and len(body) >= 4:
            hs_type = body[0]
            hs_len = int.from_bytes(body[1:4], "big")
            if hs_type in TLS_HANDSHAKE_NAMES and hs_len <= len(body):
                hs_name = TLS_HANDSHAKE_NAMES[hs_type]
                sni = _parse_sni(payload[pos:pos + 5 + rec_len]) if hs_type == TLS_CLIENT_HELLO else None
                sni_note = f", SNI={sni}" if sni else ""
                summary = f"{ver_name} Handshake: {hs_name}{sni_note} ({rec_len} bytes)"
            else:
                summary = f"{ver_name} Handshake: Encrypted Handshake Message ({rec_len} bytes)"
        elif content_type == 23:
            summary = f"{ver_name} Application Data: Encrypted payload ({rec_len} bytes)"

        records.append({
            "content_type": type_name,
            "version": ver_name,
            "length": rec_len,
            "summary": summary,
        })
        pos += 5 + rec_len
    return records


# --------------------------------------------------------------------------
# Packet level helpers
# --------------------------------------------------------------------------

def _looks_like_tls(payload: bytes) -> bool:
    """TLS records start with a content type (20-23) followed by version 0x03 0x0X."""
    return len(payload) >= 3 and payload[0] in TLS_CONTENT_TYPES and payload[1] == 3


def _describe_tcp_flags(flags: int) -> str:
    """Return comma-separated names of set TCP flags, e.g. 'PSH, ACK'."""
    names = [name for bit, name in TCP_FLAG_NAMES if flags & bit]
    return ", ".join(names) if names else "None"


def _classify(pkt, payload: bytes, sport: int | None, dport: int | None) -> str:
    """Pick a human readable protocol name for the frame (roughly its top layer)."""
    ports = (sport, dport)
    if pkt.haslayer(ARP):
        return "ARP"
    if pkt.haslayer(DNS):
        return "mDNS" if PORT_MDNS in ports else "DNS"
    if pkt.haslayer(TCP):
        # A TCP segment is named after its payload; pure ACK / SYN / FIN stay "TCP".
        if payload.startswith(HTTP_METHODS) or payload.startswith(HTTP_RESPONSE_PREFIX):
            return "HTTP"
        if _looks_like_tls(payload):
            return "TLS"
        return "TCP"
    if pkt.haslayer(UDP):
        if PORT_QUIC in ports:
            return "QUIC"
        if any(port in ports for port in PORTS_DHCP):
            return "DHCP"
        if PORT_SSDP in ports:
            return "SSDP"
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(IPv6):
        return "ICMPv6" if pkt[IPv6].nh == ICMPV6_NEXT_HEADER else "IPv6"
    if pkt.haslayer(IP):
        return "IPv4"
    return "Other"


def _packet_record(frame_no: int, pkt) -> tuple[dict, object | None, bytes]:
    """
    Build the table row for one frame.

    Returns (record, tcp_layer, tcp_payload). The TCP layer and payload are
    returned as well because the caller needs them for stream reassembly.
    """
    src = dst = None
    sport = dport = None
    payload = b""

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is not None:
        src, dst = ip.src, ip.dst
    elif pkt.haslayer(ARP):               # ARP has no IP header, but it does name two IP addresses
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst

    tcp = pkt.getlayer(TCP)
    udp = pkt.getlayer(UDP)
    if tcp is not None:
        sport, dport = int(tcp.sport), int(tcp.dport)
        payload = bytes(tcp.payload)
    elif udp is not None:
        sport, dport = int(udp.sport), int(udp.dport)

    record = {
        "frame": frame_no,
        "time": float(pkt.time),
        "src": src, "dst": dst,
        "sport": sport, "dport": dport,
        "protocol": _classify(pkt, payload, sport, dport),
        "length": len(pkt),
        "info": "",                       # filled in later (DNS name, SNI, HTTP start line...)
        "stream": None,                   # TCP stream id, set by _track_tcp_packet()
    }
    return record, tcp, payload


def _extract_packet_detail(frame_no: int, pkt, record: dict, tcp, tcp_payload: bytes,
                           prev_time: float | None, start_time: float) -> dict:
    """
    Extract full Wireshark-style layer-by-layer details and raw bytes for one packet.
    This powers the interactive Packet Details Inspector in the Packets tab.
    """
    capture_time = record["time"]
    relative_time = capture_time - start_time
    delta_time = (capture_time - prev_time) if prev_time is not None else 0.0

    frame_info = {
        "Frame Number": frame_no,
        "Arrival Time": fmt_time(capture_time),
        "Epoch Timestamp": f"{capture_time:.6f}",
        "Time Since First Frame": f"{relative_time:.6f} seconds",
        "Time Delta from Previous Frame": f"{delta_time:.6f} seconds",
        "Frame Length": f"{record['length']} bytes ({record['length'] * 8} bits)",
        "Protocol": record["protocol"],
        "Info": record["info"],
    }

    layers: list[dict] = []

    # ---- Layer 2: Ethernet II ------------------------------------------
    eth = pkt.getlayer(Ether)
    if eth is not None:
        etype = int(eth.type) if eth.type is not None else 0
        etype_name = ETHER_TYPES.get(etype, "Other")
        layers.append({
            "name": f"Ethernet II, Src: {eth.src}, Dst: {eth.dst}",
            "fields": {
                "Destination MAC": str(eth.dst),
                "Source MAC": str(eth.src),
                "EtherType": f"0x{etype:04x} ({etype_name})",
            },
        })

    # ---- Layer 2.5: ARP ------------------------------------------------
    arp = pkt.getlayer(ARP)
    if arp is not None:
        op = int(arp.op) if arp.op is not None else 0
        op_name = "Request (who-has)" if op == 1 else "Reply (is-at)" if op == 2 else str(op)
        layers.append({
            "name": f"Address Resolution Protocol ({op_name})",
            "fields": {
                "Hardware Type": str(arp.hwtype),
                "Protocol Type": f"0x{int(arp.ptype or 0):04x}",
                "Hardware Size": str(arp.hwlen),
                "Protocol Size": str(arp.plen),
                "Opcode": f"{op} ({op_name})",
                "Sender MAC Address": str(arp.hwsrc),
                "Sender IP Address": str(arp.psrc),
                "Target MAC Address": str(arp.hwdst),
                "Target IP Address": str(arp.pdst),
            },
        })

    # ---- Layer 3: IPv4 / IPv6 ------------------------------------------
    ipv4 = pkt.getlayer(IP)
    if ipv4 is not None:
        proto_num = int(ipv4.proto) if ipv4.proto is not None else 0
        proto_name = IP_PROTOS.get(proto_num, "Other")
        ihl_bytes = (int(ipv4.ihl) * 4) if ipv4.ihl else 20
        layers.append({
            "name": f"Internet Protocol Version 4, Src: {ipv4.src}, Dst: {ipv4.dst}",
            "fields": {
                "Version": "4",
                "Header Length (IHL)": f"{ihl_bytes} bytes ({ipv4.ihl or 5})",
                "Differentiated Services (TOS)": f"0x{int(ipv4.tos or 0):02x}",
                "Total Length": f"{ipv4.len} bytes",
                "Identification": f"0x{int(ipv4.id or 0):04x} ({ipv4.id})",
                "Flags": str(ipv4.flags) or "None",
                "Fragment Offset": str(ipv4.frag),
                "Time to Live (TTL)": str(ipv4.ttl),
                "Protocol": f"{proto_num} ({proto_name})",
                "Header Checksum": f"0x{int(ipv4.chksum):04x}" if ipv4.chksum is not None else "N/A",
                "Source Address": str(ipv4.src),
                "Destination Address": str(ipv4.dst),
            },
        })

    ipv6 = pkt.getlayer(IPv6)
    if ipv6 is not None:
        nh = int(ipv6.nh) if ipv6.nh is not None else 0
        layers.append({
            "name": f"Internet Protocol Version 6, Src: {ipv6.src}, Dst: {ipv6.dst}",
            "fields": {
                "Version": "6",
                "Traffic Class": f"0x{int(ipv6.tc or 0):02x}",
                "Flow Label": f"0x{int(ipv6.fl or 0):05x}",
                "Payload Length": f"{ipv6.plen} bytes",
                "Next Header": f"{nh} ({IP_PROTOS.get(nh, 'Other')})",
                "Hop Limit": str(ipv6.hlim),
                "Source Address": str(ipv6.src),
                "Destination Address": str(ipv6.dst),
            },
        })

    # ---- Layer 4: ICMP / TCP / UDP -------------------------------------
    icmp = pkt.getlayer(ICMP)
    if icmp is not None:
        icmp_type = int(icmp.type) if icmp.type is not None else 0
        layers.append({
            "name": f"Internet Control Message Protocol ({ICMP_TYPES.get(icmp_type, f'Type {icmp_type}')})",
            "fields": {
                "Type": f"{icmp_type} ({ICMP_TYPES.get(icmp_type, 'Other')})",
                "Code": str(icmp.code),
                "Checksum": f"0x{int(icmp.chksum):04x}" if icmp.chksum is not None else "N/A",
                "Identifier": str(getattr(icmp, "id", "")),
                "Sequence Number": str(getattr(icmp, "seq", "")),
            },
        })

    app_payload = b""
    if tcp is not None:
        app_payload = tcp_payload
        flags_int = int(tcp.flags)
        hdr_len = (int(tcp.dataofs) * 4) if tcp.dataofs else 20
        options_str = ", ".join(f"{k}={v}" for k, v in (tcp.options or [])) or "None"
        layers.append({
            "name": f"Transmission Control Protocol, Src Port: {tcp.sport}, Dst Port: {tcp.dport}, Len: {len(tcp_payload)}",
            "fields": {
                "Source Port": str(tcp.sport),
                "Destination Port": str(tcp.dport),
                "TCP Stream Index": str(record["stream"]),
                "Sequence Number (raw)": str(tcp.seq),
                "Acknowledgment Number (raw)": str(tcp.ack),
                "Header Length": f"{hdr_len} bytes ({tcp.dataofs or 5})",
                "Flags": f"{tcp.flags} (0x{flags_int:02x}) — {_describe_tcp_flags(flags_int)}",
                "Window Size": str(tcp.window),
                "Checksum": f"0x{int(tcp.chksum):04x}" if tcp.chksum is not None else "N/A",
                "Urgent Pointer": str(tcp.urgptr),
                "TCP Options": options_str,
                "TCP Payload Length": f"{len(tcp_payload)} bytes",
            },
        })

    udp = pkt.getlayer(UDP)
    if udp is not None:
        udp_payload = bytes(udp.payload)
        app_payload = udp_payload
        layers.append({
            "name": f"User Datagram Protocol, Src Port: {udp.sport}, Dst Port: {udp.dport}",
            "fields": {
                "Source Port": str(udp.sport),
                "Destination Port": str(udp.dport),
                "Length": f"{udp.len} bytes",
                "Checksum": f"0x{int(udp.chksum):04x}" if udp.chksum is not None else "N/A",
                "UDP Payload Length": f"{len(udp_payload)} bytes",
            },
        })

    # ---- Layer 7: DNS --------------------------------------------------
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        is_resp = bool(dns.qr)
        questions = []
        for i in range(dns.qdcount or 0):
            try:
                q = dns.qd[i]
                qname = q.qname.decode("utf-8", "replace").rstrip(".")
                qtype = DNS_QTYPES.get(int(q.qtype), str(q.qtype))
                questions.append(f"{qname} (type {qtype})")
            except Exception:
                break
        answers = []
        for i in range(dns.ancount or 0):
            try:
                rr = dns.an[i]
                rrname = rr.rrname.decode("utf-8", "replace").rstrip(".")
                rtype = DNS_QTYPES.get(int(rr.type), str(rr.type))
                answers.append(f"{rrname} → {rr.rdata} (type {rtype}, TTL={rr.ttl})")
            except Exception:
                break
        layers.append({
            "name": f"Domain Name System ({'Response' if is_resp else 'Query'})",
            "fields": {
                "Transaction ID": f"0x{int(dns.id or 0):04x}",
                "Message Type (QR)": "Response (1)" if is_resp else "Query (0)",
                "Opcode": str(dns.opcode),
                "Authoritative (AA)": str(bool(dns.aa)),
                "Truncated (TC)": str(bool(dns.tc)),
                "Recursion Desired (RD)": str(bool(dns.rd)),
                "Recursion Available (RA)": str(bool(dns.ra)),
                "Reply Code (RCODE)": DNS_RCODES.get(int(dns.rcode or 0), str(dns.rcode)),
                "Questions Count": str(dns.qdcount),
                "Answers Count": str(dns.ancount),
                "Questions": "; ".join(questions) or "None",
                "Answers": "; ".join(answers) or "None",
            },
        })

    # ---- Layer 7: TLS --------------------------------------------------
    if tcp is not None and _looks_like_tls(tcp_payload):
        tls_records = describe_tls_payload(tcp_payload)
        if tls_records:
            tls_fields = {}
            for idx, rec in enumerate(tls_records, start=1):
                tls_fields[f"Record #{idx}"] = rec["summary"]
            sni = _parse_sni(tcp_payload)
            if sni:
                tls_fields["Server Name Indication (SNI)"] = sni
            layers.append({
                "name": f"Transport Layer Security ({tls_records[0]['summary']})",
                "fields": tls_fields,
            })

    return {
        "frame": frame_no,
        "frame_info": frame_info,
        "layers": layers,
        "raw_bytes": bytes(pkt),
        "payload_bytes": app_payload,
        "http_info": None,    # enriched in _build_transactions() if this frame belongs to HTTP
    }


def _track_tcp_packet(record: dict, tcp, payload: bytes, streams: dict[int, TcpStream],
                      stream_by_key: dict[frozenset, int]) -> TcpStream:
    """
    Attach a TCP packet to its stream (creating the stream on first sight)
    and store its payload for reassembly. Returns the stream.

    A stream is identified by its two (ip, port) endpoints regardless of
    direction, which is why the key is a frozenset.
    """
    src, dst = record["src"], record["dst"]
    sport, dport = record["sport"], record["dport"]
    frame_no, t = record["frame"], record["time"]
    flags = int(tcp.flags)
    has_syn = bool(flags & TCP_FLAG_SYN)
    has_ack = bool(flags & TCP_FLAG_ACK)
    key = frozenset({(src, sport), (dst, dport)})

    # A fresh SYN on endpoints whose previous connection already carried
    # server data means the client port was reused -> start a new stream.
    if key in stream_by_key and has_syn and not has_ack and streams[stream_by_key[key]].segments["s2c"]:
        del stream_by_key[key]

    if key not in stream_by_key:
        stream_id = len(streams)
        stream_by_key[key] = stream_id
        # The sender of the first packet is the client - unless the capture
        # started mid-handshake and the first packet we see is the SYN/ACK.
        if has_syn and has_ack:
            client, server = (dst, dport), (src, sport)
        else:
            client, server = (src, sport), (dst, dport)
        streams[stream_id] = TcpStream(stream_id, client=client, server=server, start_time=t)

    stream = streams[stream_by_key[key]]
    stream.frames.append(frame_no)
    stream.total_bytes += record["length"]
    stream.end_time = t
    record["stream"] = stream.stream_id

    is_client = (src, sport) == stream.client
    seq_num = int(tcp.seq)
    if is_client and stream.client_isn is None:
        stream.client_isn = seq_num
    elif not is_client and stream.server_isn is None:
        stream.server_isn = seq_num

    if payload:
        direction = "c2s" if is_client else "s2c"
        stream.segments[direction].append(Segment(seq_num, payload, frame_no, t))
    return stream


def _parse_sni(payload: bytes) -> str | None:
    """
    Pull the server name (SNI) out of a TLS ClientHello, or return None.

    The SNI is sent in clear text even in HTTPS, which is exactly the point
    of the HTTP vs HTTPS comparison. Layout of the bytes we walk over:
        record header (5) | handshake header (4) | version (2) | random (32)
        | session id | cipher suites | compression methods | extensions
    """
    try:
        if len(payload) < 43 or payload[0] != TLS_HANDSHAKE or payload[5] != TLS_CLIENT_HELLO:
            return None
        pos = 5 + 4 + 2 + 32                                      # skip the fixed-size part
        pos += 1 + payload[pos]                                   # session id (1-byte length)
        pos += 2 + int.from_bytes(payload[pos:pos + 2], "big")    # cipher suites (2-byte length)
        pos += 1 + payload[pos]                                   # compression methods (1-byte length)
        ext_end = pos + 2 + int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        # Each extension is: type (2 bytes) | length (2 bytes) | data
        while pos + 4 <= ext_end and pos + 4 <= len(payload):
            ext_type = int.from_bytes(payload[pos:pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2:pos + 4], "big")
            if ext_type == TLS_EXT_SERVER_NAME:
                # data = list length (2) | name type (1) | name length (2) | name
                name_len = int.from_bytes(payload[pos + 7:pos + 9], "big")
                return payload[pos + 9:pos + 9 + name_len].decode("ascii", "replace")
            pos += 4 + ext_len
    except (IndexError, ValueError):
        pass                                                      # truncated / malformed hello
    return None


def _parse_dns(pkt, record: dict) -> dict | None:
    """Extract the queried name (and A / AAAA answers) from a DNS packet."""
    dns = pkt[DNS]
    try:
        name = dns.qd[0].qname.decode().rstrip(".") if dns.qd else ""     # first question
    except (AttributeError, IndexError, UnicodeDecodeError):
        name = ""
    if not name:
        return None

    is_response = bool(dns.qr)
    answers = []
    if is_response:
        for i in range(dns.ancount or 0):
            try:
                rr = dns.an[i]
                if rr.type in (DNS_TYPE_A, DNS_TYPE_AAAA):
                    answers.append(str(rr.rdata))
            except (IndexError, AttributeError):
                break                         # fewer answer records than the header promised
    return {"frame": record["frame"], "time": record["time"], "name": name,
            "is_response": is_response, "answers": answers,
            "src": record["src"], "dst": record["dst"]}


# --------------------------------------------------------------------------
# TCP reassembly
# --------------------------------------------------------------------------

# One entry of the offset map: (start_offset, end_offset, frame, time)
OffsetMap = list[tuple[int, int, int, float]]


def _reassemble(segments: list[Segment]) -> tuple[bytes, OffsetMap]:
    """
    Rebuild the byte stream of one direction of a TCP connection.

    Returns the bytes plus an offset map (start_offset, end_offset, frame,
    time), so we can later tell which frames carried which bytes of an HTTP
    message. Out-of-order segments are sorted by sequence number, and
    retransmitted / overlapping bytes are dropped.
    """
    if not segments:
        return b"", []
    base = min(s.seq for s in segments)                       # sequence number of stream offset 0
    ordered = sorted(segments, key=lambda s: ((s.seq - base) % SEQ_MODULO, s.frame))

    data = bytearray()
    offsets: OffsetMap = []
    for seg in ordered:
        rel = (seg.seq - base) % SEQ_MODULO                   # offset of this segment in the stream
        end = rel + len(seg.payload)
        if end <= len(data):            # pure retransmission - we already have these bytes
            continue
        if rel > len(data):             # gap (lost packet) - it cannot be filled, stop here
            break
        new_part = seg.payload[len(data) - rel:]              # keep only the bytes we do not have yet
        offsets.append((len(data), len(data) + len(new_part), seg.frame, seg.time))
        data.extend(new_part)
    return bytes(data), offsets


def _frames_for_range(offsets: OffsetMap, start: int, end: int) -> list[tuple[int, float]]:
    """All (frame, time) pairs whose bytes overlap the stream range [start, end)."""
    return [(frame, t) for (seg_start, seg_end, frame, t) in offsets if seg_start < end and seg_end > start]


# --------------------------------------------------------------------------
# HTTP parsing
# --------------------------------------------------------------------------

def _decode_chunked(data: bytes, pos: int) -> tuple[bytes, int]:
    """
    Decode a "Transfer-Encoding: chunked" body that starts at pos.

    Each chunk is "<size in hex>\\r\\n<data>\\r\\n"; a chunk of size 0 ends the
    body. Returns (decoded_body, position_after_the_body).
    """
    body = bytearray()
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:                              # size line is incomplete (capture cut off)
            return bytes(body), len(data)
        size_text = data[pos:line_end].split(b";")[0].strip()   # ignore optional chunk extensions
        try:
            size = int(size_text, 16)
        except ValueError:
            return bytes(body), len(data)
        pos = line_end + 2
        if size == 0:                                   # last chunk; optional trailers end with an empty line
            trailer_end = data.find(HEADER_TERMINATOR, pos - 2)
            return bytes(body), (trailer_end + 4) if trailer_end != -1 else len(data)
        body.extend(data[pos:pos + size])
        pos += size + 2                                 # skip the chunk data and its trailing CRLF


def decode_body(msg: HttpMessage) -> bytes:
    """Undo Content-Encoding (gzip / deflate / br) so the body is readable."""
    encoding = msg.headers.get("content-encoding", "").lower()
    if not encoding or not msg.body:
        return msg.body
    if "gzip" in encoding or "x-gzip" in encoding:
        try:
            return gzip.decompress(msg.body)
        except (OSError, zlib.error, EOFError):
            # Fallback for truncated gzip streams so available text is still recovered
            try:
                return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(msg.body)
            except zlib.error:
                pass
    elif "deflate" in encoding:
        try:
            return zlib.decompress(msg.body)
        except zlib.error:
            try:
                return zlib.decompress(msg.body, -zlib.MAX_WBITS)
            except zlib.error:
                pass
    elif "br" in encoding:
        try:
            import brotli  # optional dependency
            return brotli.decompress(msg.body)
        except Exception:
            pass
    return msg.body


def _parse_start_line_and_headers(head: str, is_request: bool) -> HttpMessage:
    """Turn the header block of a message (everything before the empty line) into an HttpMessage."""
    lines = head.split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()

    msg = HttpMessage(is_request=is_request, start_line=lines[0], headers=headers,
                      raw_headers=head, body=b"")
    parts = lines[0].split(" ", 2)
    if is_request:                                      # "GET /path HTTP/1.1"
        msg.method = parts[0]
        msg.uri = parts[1] if len(parts) > 1 else ""
        msg.version = parts[2] if len(parts) > 2 else ""
    else:                                               # "HTTP/1.1 200 OK"
        msg.version = parts[0]
        try:
            msg.status_code = int(parts[1])
        except (IndexError, ValueError):
            msg.status_code = None
        msg.reason = parts[2] if len(parts) > 2 else ""
    return msg


def _parse_http_messages(data: bytes, offsets: OffsetMap, expect_request: bool,
                         request_methods: list[str] | None = None) -> list[HttpMessage]:
    """
    Split one reassembled direction into HTTP messages.

    A keep-alive connection carries several messages back to back, so after
    each message we must know exactly where its body ends. request_methods
    (only for responses) lists the methods of the requests in order, because
    the response to a HEAD request never has a body.
    """
    start_token = HTTP_METHODS if expect_request else HTTP_RESPONSE_PREFIX
    messages = []
    pos = 0
    response_index = 0                  # index of the request this response answers
    while pos < len(data):
        # RFC 9112 section 2.2: skip any extra CRLF between keep-alive messages
        while pos < len(data) and data[pos:pos + 2] == b"\r\n":
            pos += 2
        if pos >= len(data) or not data.startswith(start_token, pos):
            break                                       # not HTTP (anymore) - stop parsing
        header_end = data.find(HEADER_TERMINATOR, pos)
        if header_end == -1:
            break                                       # incomplete headers
        msg = _parse_start_line_and_headers(data[pos:header_end].decode("iso-8859-1"), expect_request)
        headers = msg.headers
        body_start = header_end + len(HEADER_TERMINATOR)

        # ---- find where the body ends (rules of RFC 9112 section 6) -----
        no_body = False
        if not expect_request:
            code = msg.status_code or 0
            req_method = (request_methods[response_index]
                          if request_methods and response_index < len(request_methods) else "")
            # 1xx, 204 and 304 responses, and answers to HEAD, never have a body
            no_body = code < 200 or code in (204, 304) or req_method == "HEAD"
        if no_body:
            body_end = body_start
        elif "chunked" in headers.get("transfer-encoding", "").lower():
            msg.body, body_end = _decode_chunked(data, body_start)
        elif "content-length" in headers:
            try:
                length = int(headers["content-length"])
            except ValueError:
                length = 0
            body_end = min(body_start + length, len(data))   # the capture may end before the body does
            msg.body = data[body_start:body_end]
        elif expect_request:
            body_end = body_start                       # a request without a length has no body
        else:
            body_end = len(data)                        # response body runs until the connection closes
            msg.body = data[body_start:body_end]

        # ---- which frames carried this message ---------------------------
        covering = _frames_for_range(offsets, pos, body_end)
        if covering:
            msg.frames = sorted(frame for frame, _ in covering)
            msg.first_frame = covering[0][0]
            # The message is complete only when its LAST ARRIVING segment shows up
            # (segments may arrive out of order) - Wireshark shows it in that frame.
            msg.last_frame, msg.last_time = max(covering)
        messages.append(msg)

        # A 1xx response (e.g. 100 Continue) is followed by the real response to the same request.
        if not expect_request and (msg.status_code or 0) >= 200:
            response_index += 1
        pos = body_end
    return messages


def _build_transactions(streams: dict[int, TcpStream], packets: list[dict],
                        packet_details: dict[int, dict]) -> list[HttpTransaction]:
    """
    Reassemble every TCP stream, parse the HTTP messages of both directions
    and pair each request with its response.

    HTTP/1.x answers requests in the order they were sent, so within a
    stream the i-th request is matched with the i-th final response.
    Also labels the request / response frames as HTTP in the packet table
    and attaches HTTP layer details to each participating packet.
    """
    transactions: list[HttpTransaction] = []
    for stream in streams.values():
        client_data, client_offsets = _reassemble(stream.segments["c2s"])
        if not client_data.startswith(HTTP_METHODS):
            continue                                    # not a cleartext HTTP stream (e.g. TLS)
        requests = _parse_http_messages(client_data, client_offsets, expect_request=True)
        server_data, server_offsets = _reassemble(stream.segments["s2c"])
        responses = _parse_http_messages(server_data, server_offsets, expect_request=False,
                                         request_methods=[r.method for r in requests])
        # interim 1xx responses (100 Continue) are not the answer to the request
        final_responses = [r for r in responses if (r.status_code or 0) >= 200]

        for i, request in enumerate(requests):
            response = final_responses[i] if i < len(final_responses) else None
            tx = HttpTransaction(
                tx_id=0, stream_id=stream.stream_id,
                client_ip=stream.client[0], client_port=stream.client[1],
                server_ip=stream.server[0], server_port=stream.server[1],
                request=request, response=response)
            transactions.append(tx)
            # show the HTTP start line in the packet table, like Wireshark's Info column
            for msg in (request, response):
                if msg is not None and msg.last_frame:
                    packets[msg.last_frame - 1]["protocol"] = "HTTP"
                    packets[msg.last_frame - 1]["info"] = msg.start_line

    # number the transactions in the order their requests appear in the capture
    transactions.sort(key=lambda tx: tx.request.last_frame)
    for tx_id, tx in enumerate(transactions, start=1):
        tx.tx_id = tx_id
        _attach_http_to_packet_details(tx, packet_details)
    return transactions


def _attach_http_to_packet_details(tx: HttpTransaction, packet_details: dict[int, dict]) -> None:
    """Attach an HTTP protocol layer to every packet that carried bytes of `tx`."""
    for role, msg in (("Request", tx.request), ("Response", tx.response)):
        if msg is None:
            continue
        decoded = decode_body(msg)
        total_segs = len(msg.frames)
        for seg_idx, frame_no in enumerate(msg.frames, start=1):
            detail = packet_details.get(frame_no)
            if detail is None:
                continue
            seg_label = f" (Segment {seg_idx} of {total_segs})" if total_segs > 1 else ""
            fields = {
                "Transaction ID": f"tx {tx.tx_id} (Stream {tx.stream_id})",
                "Message Role": f"HTTP {role}{seg_label}",
                "Start Line": msg.start_line,
                "HTTP Version": msg.version,
            }
            if msg.is_request:
                fields["Method"] = msg.method
                fields["Request URI"] = msg.uri
                fields["Host"] = msg.headers.get("host", "")
            else:
                fields["Status Code"] = f"{msg.status_code} {msg.reason}"
                if tx.response_time is not None:
                    fields["Response Time"] = f"{tx.response_time * 1000:.2f} ms (from frame {tx.request.last_frame})"
            if total_segs > 1:
                fields["Reassembled Frames"] = f"{total_segs} segments: {msg.frames} (completed in frame {msg.last_frame})"
            for h_name, h_val in msg.headers.items():
                fields[f"Header: {h_name}"] = h_val
            if decoded:
                fields["Decoded Body Size"] = f"{len(decoded)} bytes"

            detail["layers"].append({
                "name": f"Hypertext Transfer Protocol — {msg.start_line}{seg_label}",
                "fields": fields,
            })
            detail["http_info"] = {
                "tx_id": tx.tx_id,
                "role": role,
                "start_line": msg.start_line,
                "raw_headers": msg.raw_headers,
                "decoded_body": decoded,
                "frames": msg.frames,
                "last_frame": msg.last_frame,
            }


def _enrich_tcp_packet_details(streams: dict[int, TcpStream], packets: list[dict],
                               packet_details: dict[int, dict]) -> None:
    """
    Add relative sequence numbers, retransmission / out-of-order notes, and
    final frame info to `packet_details` after all packets have been read.
    """
    for stream in streams.values():
        for direction, segs in stream.segments.items():
            if not segs:
                continue
            base = min(s.seq for s in segs)
            max_end_so_far = 0
            for seg in segs:
                rel = (seg.seq - base) % SEQ_MODULO
                end = rel + len(seg.payload)
                detail = packet_details.get(seg.frame)
                tcp_layer = next((ly for ly in (detail["layers"] if detail else [])
                                  if ly["name"].startswith("Transmission Control Protocol")), None)
                if tcp_layer is not None:
                    tcp_layer["fields"]["Sequence Number (relative)"] = f"{rel} (next: {end})"
                if end <= max_end_so_far:
                    if tcp_layer is not None:
                        tcp_layer["fields"]["TCP Analysis Flag"] = "Retransmission (duplicate sequence bytes)"
                elif rel < max_end_so_far:
                    if tcp_layer is not None:
                        tcp_layer["fields"]["TCP Analysis Flag"] = "Out-of-Order / Overlapping Segment"
                if end > max_end_so_far:
                    max_end_so_far = end

    for p in packets:
        detail = packet_details.get(p["frame"])
        if detail is not None:
            detail["frame_info"]["Protocol"] = p["protocol"]
            detail["frame_info"]["Info"] = p["info"]
            if p["stream"] is not None:
                detail["frame_info"]["TCP Stream"] = str(p["stream"])


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------

def analyze_pcap(path: str, file_name: str | None = None) -> CaptureAnalysis:
    """
    Read a PCAP / PCAPNG file and return everything extracted from it.

    Pass 1 walks over the packets once: builds the per-frame table, extracts
    layer-by-layer packet details, groups TCP packets into streams and collects
    TLS SNI and DNS records.
    Pass 2 reassembles the streams, parses HTTP out of them and enriches the
    packet details with HTTP and TCP sequence analysis.
    """
    packets: list[dict] = []
    streams: dict[int, TcpStream] = {}
    stream_by_key: dict[frozenset, int] = {}       # {endpoint pair} -> id of its current stream
    tls_hellos: list[dict] = []
    dns_queries: list[dict] = []
    packet_details: dict[int, dict] = {}
    start_time: float | None = None
    prev_time: float | None = None

    with PcapReader(path) as reader:               # PcapReader handles both pcap and pcapng
        for frame_no, pkt in enumerate(reader, start=1):
            record, tcp, payload = _packet_record(frame_no, pkt)
            if start_time is None:
                start_time = record["time"]

            if tcp is not None and record["src"] is not None:
                stream = _track_tcp_packet(record, tcp, payload, streams, stream_by_key)
                sni = _parse_sni(payload)
                if sni:
                    tls_hellos.append({"frame": frame_no, "time": record["time"],
                                       "client": record["src"], "server": record["dst"],
                                       "server_port": record["dport"], "sni": sni,
                                       "stream": stream.stream_id})
                    record["info"] = f"TLS ClientHello, SNI={sni}"
                elif _looks_like_tls(payload):
                    tls_recs = describe_tls_payload(payload)
                    if tls_recs:
                        record["info"] = tls_recs[0]["summary"]

            if pkt.haslayer(DNS):
                dns_record = _parse_dns(pkt, record)
                if dns_record:
                    dns_queries.append(dns_record)
                    record["info"] = ("DNS response " if dns_record["is_response"] else "DNS query ") \
                        + dns_record["name"]

            if tcp is not None and not record["info"]:   # default info for plain TCP segments
                record["info"] = f"{record['sport']} → {record['dport']} [{tcp.flags}] len={len(payload)}"

            packet_details[frame_no] = _extract_packet_detail(
                frame_no, pkt, record, tcp, payload, prev_time, start_time)
            prev_time = record["time"]
            packets.append(record)

    transactions = _build_transactions(streams, packets, packet_details)
    _enrich_tcp_packet_details(streams, packets, packet_details)
    return CaptureAnalysis(file_name=file_name or path, packets=packets, streams=streams,
                           transactions=transactions, tls_hellos=tls_hellos,
                           dns_queries=dns_queries, packet_details=packet_details)


# --------------------------------------------------------------------------
# Small helpers used by the UI and the AI module
# --------------------------------------------------------------------------

def fmt_time(epoch: float | None) -> str:
    """Epoch seconds -> readable local time with milliseconds."""
    if epoch is None:
        return "-"
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def transaction_row(tx: HttpTransaction, capture_start: float) -> dict:
    """Flat dict for one transaction - used for the tables and as AI context."""
    req, resp = tx.request, tx.response
    return {
        "tx": tx.tx_id,
        "stream": tx.stream_id,
        "method": req.method,
        "host": req.headers.get("host", ""),
        "uri": req.uri,
        "http_version": req.version,
        "src": f"{tx.client_ip}:{tx.client_port}",
        "dst": f"{tx.server_ip}:{tx.server_port}",
        "src_ip": tx.client_ip,
        "src_port": tx.client_port,
        "dst_ip": tx.server_ip,
        "dst_port": tx.server_port,
        "status": resp.status_code if resp else None,
        "reason": resp.reason if resp else "",
        "content_type": resp.headers.get("content-type", "") if resp else "",
        "content_length": resp.headers.get("content-length", "") if resp else "",
        "server": resp.headers.get("server", "") if resp else "",
        "request_frame": req.last_frame,
        "response_frame": resp.last_frame if resp else None,
        "request_time_rel": round(req.last_time - capture_start, 6),
        "response_time_s": round(tx.response_time, 6) if resp else None,
        "response_segments": len(resp.frames) if resp else 0,
        "response_frames": resp.frames if resp else [],
        "user_agent": req.headers.get("user-agent", ""),
    }
