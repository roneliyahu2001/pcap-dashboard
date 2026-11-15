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

from src.pcap_analyzer import CaptureAnalysis, analyze_pcap, decode_body, transaction_row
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


if __name__ == "__main__":
    unittest.main()
