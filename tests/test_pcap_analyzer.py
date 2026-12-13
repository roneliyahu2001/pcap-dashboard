"""
Tests for src/pcap_analyzer.py.

They run the analyzer on the synthetic capture from make_test_pcap.py, whose
correct answers are known in advance (see the frame list in that file).

Run from the project root:
    python -m unittest
"""

import os
import tempfile
import unittest

from scapy.all import wrpcap

from src.pcap_analyzer import (
    CaptureAnalysis,
    analyze_pcap,
    clean_ascii,
    decode_body,
    describe_tls_payload,
    format_hex_dump,
    is_probably_binary,
    transaction_row,
)
from tests.make_test_pcap import CLIENT, SERVER, build_packets


def analyze_synthetic_capture() -> CaptureAnalysis:
    """Write the synthetic capture to a temporary file and analyze it."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        path = tmp.name
    try:
        wrpcap(path, build_packets())
        return analyze_pcap(path, file_name="synthetic_test.pcap")
    finally:
        os.unlink(path)


class CaptureSummaryTest(unittest.TestCase):
    """General capture information (Overview tab)."""

    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_synthetic_capture()

    def test_packet_count_and_frame_numbers(self):
        self.assertEqual(self.analysis.packet_count, 23)
        # frame numbers start at 1, like in Wireshark
        self.assertEqual([p["frame"] for p in self.analysis.packets], list(range(1, 24)))
        self.assertIsNone(self.analysis.frame(0))
        self.assertIsNone(self.analysis.frame(24))

    def test_duration(self):
        self.assertAlmostEqual(self.analysis.duration, 2.670, places=3)

    def test_tcp_streams(self):
        streams = self.analysis.streams
        self.assertEqual(len(streams), 3)
        self.assertEqual(streams[0].client, (CLIENT, 51000))
        self.assertEqual(streams[0].server, (SERVER, 80))

    def test_protocol_labels(self):
        protocols = {p["frame"]: p["protocol"] for p in self.analysis.packets}
        self.assertEqual(protocols[1], "DNS")
        self.assertEqual(protocols[3], "TCP")       # SYN: no payload
        self.assertEqual(protocols[6], "HTTP")      # GET request
        self.assertEqual(protocols[19], "TLS")      # ClientHello

    def test_dns_and_tls_sni(self):
        queries = [d for d in self.analysis.dns_queries if not d["is_response"]]
        self.assertEqual([d["name"] for d in queries], ["httpbin.org"])
        self.assertEqual([(h["frame"], h["sni"]) for h in self.analysis.tls_hellos], [(19, "www.google.com")])


class HttpTransactionsTest(unittest.TestCase):
    """HTTP parsing and request/response matching (HTTP tab)."""

    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_synthetic_capture()
        cls.get_form, cls.favicon, cls.post_form = cls.analysis.transactions

    def test_three_transactions_found(self):
        self.assertEqual(len(self.analysis.transactions), 3)

    def test_get_request_fields(self):
        request = self.get_form.request
        self.assertEqual((request.method, request.uri, request.version), ("GET", "/forms/post", "HTTP/1.1"))
        self.assertEqual(request.headers["host"], "httpbin.org")
        self.assertEqual(request.last_frame, 6)

    def test_response_split_into_segments(self):
        """The 200 OK arrives in frames 7, 8, 10; frame 9 is a retransmission and must be ignored."""
        response = self.get_form.response
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.frames, [7, 8, 10])
        self.assertEqual(response.last_frame, 10)
        self.assertEqual(len(decode_body(response)), int(response.headers["content-length"]))

    def test_response_time(self):
        """Measured from the request frame to the frame that completed the response."""
        self.assertAlmostEqual(self.get_form.response_time, 0.155, places=3)
        self.assertAlmostEqual(self.post_form.response_time, 0.321, places=3)

    def test_error_response(self):
        self.assertEqual(self.favicon.request.uri, "/favicon.ico")
        self.assertEqual((self.favicon.request.last_frame, self.favicon.response.last_frame), (14, 15))
        self.assertEqual(self.favicon.response.status_code, 404)

    def test_keep_alive_post_on_same_stream(self):
        """The POST reuses stream 0 and must be matched with the second response of that stream."""
        self.assertEqual(self.post_form.stream_id, self.get_form.stream_id)
        self.assertEqual(self.post_form.request.method, "POST")
        self.assertIn(b"custname=Ron", self.post_form.request.body)
        self.assertEqual(self.post_form.request.last_frame, 21)

    def test_out_of_order_chunked_response(self):
        """Frames 22 and 23 arrive swapped; the body is chunked and must be decoded."""
        response = self.post_form.response
        self.assertEqual(response.last_frame, 23)
        self.assertEqual(decode_body(response), b'{"form": {"custname": "Ron", "size": "medium"}}')

    def test_transaction_row(self):
        row = transaction_row(self.get_form, self.analysis.start_time)
        self.assertEqual((row["method"], row["host"], row["uri"], row["status"]),
                         ("GET", "httpbin.org", "/forms/post", 200))
        self.assertEqual((row["request_frame"], row["response_frame"], row["response_segments"]), (6, 10, 3))
        self.assertEqual((row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"]),
                         (CLIENT, 51000, SERVER, 80))


class PacketDetailsAndStreamHelpersTest(unittest.TestCase):
    """Per-packet layer inspection and anti-gibberish stream helpers."""

    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_synthetic_capture()

    def test_every_packet_has_full_details(self):
        for frame_no in range(1, self.analysis.packet_count + 1):
            detail = self.analysis.frame_details(frame_no)
            self.assertIsNotNone(detail)
            self.assertEqual(detail["frame"], frame_no)
            self.assertTrue(detail["layers"])
            self.assertTrue(detail["raw_bytes"])

    def test_dns_packet_layers(self):
        detail = self.analysis.frame_details(1)
        layer_names = [ly["name"] for ly in detail["layers"]]
        self.assertTrue(any("Ethernet II" in n for n in layer_names))
        self.assertTrue(any("Internet Protocol Version 4" in n for n in layer_names))
        self.assertTrue(any("User Datagram Protocol" in n for n in layer_names))
        self.assertTrue(any("Domain Name System" in n for n in layer_names))

    def test_http_and_retransmission_packet_details(self):
        # Frame 7 is the first segment of the 3-segment HTTP 200 OK response
        detail_7 = self.analysis.frame_details(7)
        self.assertIsNotNone(detail_7["http_info"])
        self.assertEqual(detail_7["http_info"]["tx_id"], 1)
        self.assertEqual(detail_7["http_info"]["role"], "Response")

        # Frame 9 is a TCP retransmission of Frame 8
        detail_9 = self.analysis.frame_details(9)
        tcp_layer = next(ly for ly in detail_9["layers"] if "Transmission Control Protocol" in ly["name"])
        self.assertIn("Retransmission", tcp_layer["fields"].get("TCP Analysis Flag", ""))

    def test_tls_packet_details_and_description(self):
        detail_19 = self.analysis.frame_details(19)
        tls_recs = describe_tls_payload(detail_19["payload_bytes"])
        self.assertEqual(len(tls_recs), 1)
        self.assertIn("ClientHello", tls_recs[0]["summary"])
        self.assertIn("www.google.com", tls_recs[0]["summary"])

    def test_binary_detection_and_clean_ascii_no_gibberish(self):
        binary_data = b"\x17\x03\x03\x00\x20" + b"\xaa\xff\x00\x81" * 8
        self.assertTrue(is_probably_binary(binary_data))
        self.assertFalse(is_probably_binary(b"GET /forms/post HTTP/1.1\r\nHost: httpbin.org\r\n\r\n"))
        ascii_view = clean_ascii(binary_data)
        self.assertNotIn("\ufffd", ascii_view)
        hex_view = format_hex_dump(binary_data)
        self.assertIn("0000", hex_view)


if __name__ == "__main__":
    unittest.main()
