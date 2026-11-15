"""
pcap_analyzer.py - extracts structured data from a PCAP / PCAPNG file.

Everything the dashboard (and the AI) knows about the capture comes from
this module. Raw packets are read with Scapy and all the analysis on top of
them is done here:

  * a per-frame table (frame number, time, addresses, ports, protocol, length)
  * TCP stream reassembly, separately for each direction
  * HTTP/1.x request / response parsing and request <-> response matching
  * TLS ClientHello SNI extraction (shows what HTTPS still reveals)
  * DNS query / response extraction

Frame numbers start at 1, exactly like in Wireshark, so every value shown in
the dashboard can be checked against the original capture.

Public API:
    analyze_pcap(path)   -> CaptureAnalysis
    transaction_row(tx)  -> flat dict for tables / AI context
    decode_body(msg)     -> HTTP body with gzip / deflate removed
    fmt_time(epoch)      -> human readable timestamp
"""

from __future__ import annotations

import gzip
import zlib
from dataclasses import dataclass, field
from datetime import datetime

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, IPv6, PcapReader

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
SEQ_MODULO = 2 ** 32                     # TCP sequence numbers are 32 bit and wrap around

TLS_CONTENT_TYPES = (20, 21, 22, 23)     # ChangeCipherSpec, Alert, Handshake, ApplicationData
TLS_HANDSHAKE = 22                       # TLS record content type "Handshake"
TLS_CLIENT_HELLO = 1                     # handshake message type "ClientHello"
TLS_EXT_SERVER_NAME = 0                  # extension number of server_name (SNI)

DNS_TYPE_A, DNS_TYPE_AAAA = 1, 28        # IPv4 / IPv6 address records
ICMPV6_NEXT_HEADER = 58                  # value of the IPv6 "next header" field for ICMPv6

# Well-known UDP ports used to name the protocol of a datagram.
PORT_MDNS, PORT_QUIC, PORT_SSDP = 5353, 443, 1900
PORTS_DHCP = (67, 68)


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


@dataclass
class CaptureAnalysis:
    """Everything extracted from one capture file."""
    file_name: str
    packets: list[dict]              # one record per frame, see _packet_record()
    streams: dict[int, TcpStream]
    transactions: list[HttpTransaction]
    tls_hellos: list[dict]           # one entry per TLS ClientHello that carried an SNI
    dns_queries: list[dict]          # DNS queries and responses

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
        """Return the packet record for a Wireshark frame number (1-based)."""
        if 1 <= number <= len(self.packets):
            return self.packets[number - 1]
        return None


# --------------------------------------------------------------------------
# Packet level helpers
# --------------------------------------------------------------------------

def _looks_like_tls(payload: bytes) -> bool:
    """TLS records start with a content type (20-23) followed by version 0x03 0x0X."""
    return len(payload) >= 3 and payload[0] in TLS_CONTENT_TYPES and payload[1] == 3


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
    if payload:
        direction = "c2s" if (src, sport) == stream.client else "s2c"
        stream.segments[direction].append(Segment(int(tcp.seq), payload, frame_no, t))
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
    """Undo Content-Encoding (gzip / deflate) so the body is readable."""
    encoding = msg.headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            return gzip.decompress(msg.body)
        if "deflate" in encoding:
            return zlib.decompress(msg.body)
    except (OSError, zlib.error, EOFError):
        pass                                            # truncated or not really compressed: show as is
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
        if not data.startswith(start_token, pos):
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
        elif expect_request:
            body_end = body_start                       # a request without a length has no body
        else:
            body_end = len(data)                        # response body runs until the connection closes
        if not msg.body:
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


def _build_transactions(streams: dict[int, TcpStream], packets: list[dict]) -> list[HttpTransaction]:
    """
    Reassemble every TCP stream, parse the HTTP messages of both directions
    and pair each request with its response.

    HTTP/1.x answers requests in the order they were sent, so within a
    stream the i-th request is matched with the i-th final response.
    Also labels the request / response frames as HTTP in the packet table.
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
            transactions.append(HttpTransaction(
                tx_id=0, stream_id=stream.stream_id,
                client_ip=stream.client[0], client_port=stream.client[1],
                server_ip=stream.server[0], server_port=stream.server[1],
                request=request, response=response))
            # show the HTTP start line in the packet table, like Wireshark's Info column
            for msg in (request, response):
                if msg is not None and msg.last_frame:
                    packets[msg.last_frame - 1]["protocol"] = "HTTP"
                    packets[msg.last_frame - 1]["info"] = msg.start_line

    # number the transactions in the order their requests appear in the capture
    transactions.sort(key=lambda tx: tx.request.last_frame)
    for tx_id, tx in enumerate(transactions, start=1):
        tx.tx_id = tx_id
    return transactions


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------

def analyze_pcap(path: str, file_name: str | None = None) -> CaptureAnalysis:
    """
    Read a PCAP / PCAPNG file and return everything extracted from it.

    Pass 1 walks over the packets once: builds the per-frame table, groups
    TCP packets into streams and collects TLS SNI and DNS records.
    Pass 2 reassembles the streams and parses HTTP out of them.
    """
    packets: list[dict] = []
    streams: dict[int, TcpStream] = {}
    stream_by_key: dict[frozenset, int] = {}       # {endpoint pair} -> id of its current stream
    tls_hellos: list[dict] = []
    dns_queries: list[dict] = []

    with PcapReader(path) as reader:               # PcapReader handles both pcap and pcapng
        for frame_no, pkt in enumerate(reader, start=1):
            record, tcp, payload = _packet_record(frame_no, pkt)

            if tcp is not None and record["src"] is not None:
                stream = _track_tcp_packet(record, tcp, payload, streams, stream_by_key)
                sni = _parse_sni(payload)
                if sni:
                    tls_hellos.append({"frame": frame_no, "time": record["time"],
                                       "client": record["src"], "server": record["dst"],
                                       "server_port": record["dport"], "sni": sni,
                                       "stream": stream.stream_id})
                    record["info"] = f"TLS ClientHello, SNI={sni}"

            if pkt.haslayer(DNS):
                dns_record = _parse_dns(pkt, record)
                if dns_record:
                    dns_queries.append(dns_record)
                    record["info"] = ("DNS response " if dns_record["is_response"] else "DNS query ") \
                        + dns_record["name"]

            if tcp is not None and not record["info"]:   # default info for plain TCP segments
                record["info"] = f"{record['sport']} → {record['dport']} [{tcp.flags}] len={len(payload)}"
            packets.append(record)

    transactions = _build_transactions(streams, packets)
    return CaptureAnalysis(file_name=file_name or path, packets=packets, streams=streams,
                           transactions=transactions, tls_hellos=tls_hellos,
                           dns_queries=dns_queries)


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
        "user_agent": req.headers.get("user-agent", ""),
    }
