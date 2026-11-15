"""
make_test_pcap.py - builds a small SYNTHETIC capture for testing the dashboard.

It is NOT a real recording (the assignment needs your own Wireshark capture).
It contains cases whose answers we know in advance, so we can check the
parser: a GET whose response is split into 3 TCP segments, a retransmitted
segment, an out-of-order segment, a POST form submission with a chunked
response, a 404, DNS, and a TLS ClientHello with SNI.

Frames of the generated capture (23 packets):
     1-2    DNS query + answer for httpbin.org
     3-5    TCP handshake, stream 0 (port 80)
     6      GET /forms/post
     7-10   200 OK in 3 segments (frame 9 retransmits frame 8)
    11-13   TCP handshake, stream 1 (port 80)
    14-15   GET /favicon.ico -> 404
    16-18   TCP handshake, stream 2 (port 443)
    19-20   TLS ClientHello (SNI www.google.com) + encrypted data
    21      POST /post (form) on stream 0 (keep-alive)
    22-23   200 OK, chunked, the two segments arrive in the wrong order

Usage (from the project root):
    python -m tests.make_test_pcap samples/synthetic_test.pcap
"""

import sys

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, wrpcap

CLIENT, SERVER, DNS_SRV, TLS_SRV = "192.168.1.10", "54.204.39.132", "192.168.1.1", "142.250.75.14"
ETH = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
START_TIME = 1_760_000_000.0             # timestamp just before the first packet (epoch seconds)
CLIENT_ISN, SERVER_ISN = 1000, 5000      # initial TCP sequence numbers
DEFAULT_OUTPUT = "synthetic_test.pcap"


class CaptureBuilder:
    """Collects packets and gives each one a timestamp later than the previous one."""

    def __init__(self):
        self.packets = []
        self.clock = START_TIME

    def add(self, pkt, dt=0.001):
        """Append a packet with a timestamp dt seconds after the previous one."""
        self.clock += dt
        pkt.time = self.clock
        self.packets.append(pkt)

    def tcp_connect(self, cport, sport, server):
        """Three-way handshake; returns the mutable sequence state [client_seq, server_seq]."""
        c, s = CLIENT_ISN, SERVER_ISN
        self.add(ETH / IP(src=CLIENT, dst=server) / TCP(sport=cport, dport=sport, flags="S", seq=c))
        self.add(ETH / IP(src=server, dst=CLIENT) / TCP(sport=sport, dport=cport, flags="SA", seq=s, ack=c + 1), 0.02)
        self.add(ETH / IP(src=CLIENT, dst=server) / TCP(sport=cport, dport=sport, flags="A", seq=c + 1, ack=s + 1))
        return [c + 1, s + 1]

    def client_data(self, state, cport, sport, server, data, dt=0.001):
        """Client -> server data segment; advances the client sequence number."""
        self.add(ETH / IP(src=CLIENT, dst=server) /
                 TCP(sport=cport, dport=sport, flags="PA", seq=state[0], ack=state[1]) / data, dt)
        state[0] += len(data)

    def server_data(self, state, cport, sport, server, data, dt=0.001, seq=None):
        """
        Server -> client data segment.

        With an explicit seq the segment is sent "out of band" (a retransmission
        or an out-of-order segment) and the server sequence number is NOT advanced.
        """
        self.add(ETH / IP(src=server, dst=CLIENT) /
                 TCP(sport=sport, dport=cport, flags="PA", seq=state[1] if seq is None else seq, ack=state[0]) / data, dt)
        if seq is None:
            state[1] += len(data)


def _tls_client_hello(server_name: bytes) -> bytes:
    """A minimal TLS ClientHello record whose only extension is server_name (SNI)."""
    extension = (b"\x00\x00" + (len(server_name) + 5).to_bytes(2, "big") +          # type 0 = server_name
                 (len(server_name) + 3).to_bytes(2, "big") + b"\x00" +              # list length, type 0 = host
                 len(server_name).to_bytes(2, "big") + server_name)
    body = (b"\x03\x03" + b"\x11" * 32 +             # version TLS 1.2 + 32 "random" bytes
            b"\x00" +                                # empty session id
            b"\x00\x02\x13\x01" +                    # one cipher suite
            b"\x01\x00" +                            # one compression method (null)
            len(extension).to_bytes(2, "big") + extension)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body                       # type 1 = ClientHello
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake          # record type 22 = handshake


def build_packets() -> list:
    """Build and return the packets of the synthetic capture (see the frame list above)."""
    cap = CaptureBuilder()

    # ---- DNS ---------------------------------------------------------------
    cap.add(ETH / IP(src=CLIENT, dst=DNS_SRV) / UDP(sport=50000, dport=53) /
            DNS(id=1, rd=1, qd=DNSQR(qname="httpbin.org")))
    cap.add(ETH / IP(src=DNS_SRV, dst=CLIENT) / UDP(sport=53, dport=50000) /
            DNS(id=1, qr=1, qd=DNSQR(qname="httpbin.org"), an=DNSRR(rrname="httpbin.org", rdata=SERVER)), 0.015)

    # ---- Stream 0: GET /forms/post, response in 3 segments (one retransmitted)
    http = cap.tcp_connect(51000, 80, SERVER)
    cap.client_data(http, 51000, 80, SERVER, b"GET /forms/post HTTP/1.1\r\nHost: httpbin.org\r\n"
                    b"User-Agent: Mozilla/5.0 (Macintosh) TestBrowser/1.0\r\nAccept: text/html\r\n\r\n")
    page = b"<html><body><form method='post' action='/post'>" + b"x" * 1400 + b"</form></body></html>"
    response = (b"HTTP/1.1 200 OK\r\nServer: gunicorn/19.9.0\r\nContent-Type: text/html; charset=utf-8\r\n"
                b"Content-Length: " + str(len(page)).encode() + b"\r\n\r\n" + page)
    part1, part2, part3 = response[:600], response[600:1200], response[1200:]
    cap.server_data(http, 51000, 80, SERVER, part1, 0.150)
    part2_seq = http[1]
    cap.server_data(http, 51000, 80, SERVER, part2, 0.002)
    cap.server_data(http, 51000, 80, SERVER, part2, 0.001, seq=part2_seq)      # retransmission of part2
    cap.server_data(http, 51000, 80, SERVER, part3, 0.002)

    # ---- Stream 1: favicon -> 404 ------------------------------------------
    favicon = cap.tcp_connect(51001, 80, SERVER)
    cap.client_data(favicon, 51001, 80, SERVER, b"GET /favicon.ico HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
    cap.server_data(favicon, 51001, 80, SERVER, b"HTTP/1.1 404 NOT FOUND\r\nServer: gunicorn/19.9.0\r\n"
                    b"Content-Type: text/html\r\nContent-Length: 9\r\n\r\nNot Found", 0.080)

    # ---- Stream 2: TLS ClientHello with SNI --------------------------------
    tls = cap.tcp_connect(51002, 443, TLS_SRV)
    cap.client_data(tls, 51002, 443, TLS_SRV, _tls_client_hello(b"www.google.com"))
    cap.server_data(tls, 51002, 443, TLS_SRV, b"\x17\x03\x03\x00\x20" + b"\xaa" * 32, 0.030)   # application data

    # ---- Stream 0 again: POST form (keep-alive), chunked response, out of order
    form = b"custname=Ron&custtel=0501234567&size=medium&topping=cheese&comments=test"
    cap.client_data(http, 51000, 80, SERVER, b"POST /post HTTP/1.1\r\nHost: httpbin.org\r\n"
                    b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                    str(len(form)).encode() + b"\r\n\r\n" + form, 2.0)
    json_body = b'{"form": {"custname": "Ron", "size": "medium"}}'
    chunked = (b"HTTP/1.1 200 OK\r\nServer: gunicorn/19.9.0\r\nContent-Type: application/json\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n" +
               hex(len(json_body))[2:].encode() + b"\r\n" + json_body + b"\r\n0\r\n\r\n")
    first, second = chunked[:90], chunked[90:]
    first_seq = http[1]
    cap.server_data(http, 51000, 80, SERVER, second, 0.320, seq=first_seq + len(first))   # second half arrives first
    cap.server_data(http, 51000, 80, SERVER, first, 0.001, seq=first_seq)

    return cap.packets


def main() -> None:
    output = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_OUTPUT
    packets = build_packets()
    wrpcap(output, packets)
    print(f"wrote {len(packets)} packets to {output}")


if __name__ == "__main__":
    main()
