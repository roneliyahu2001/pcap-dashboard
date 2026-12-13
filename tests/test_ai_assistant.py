"""
Tests for the parts of src/ai_assistant.py that do NOT call an AI provider:
the context that is sent to the model, the evidence verification and the
answers computed directly from the capture. No API key or network is needed.

Run from the project root:
    python -m unittest
"""

import json
import unittest
from unittest.mock import MagicMock, patch

from google.genai import errors as genai_errors

from src.ai_assistant import ask_ai, build_context, evidence_frame, local_answer, verify_evidence
from src.pcap_analyzer import fmt_time
from tests.test_pcap_analyzer import analyze_synthetic_capture


class BuildContextTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_synthetic_capture()

    def test_context_is_json_serializable(self):
        """The context is sent to the model as JSON text, so it must not contain bytes or objects."""
        context = build_context(self.analysis, selected_stream=0)
        text = json.dumps(context)
        self.assertIn("/forms/post", text)
        self.assertIn("www.google.com", text)


class VerifyEvidenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_synthetic_capture()
        cls.frame_10_time = fmt_time(cls.analysis.frame(10)["time"])

    def status_of(self, evidence_item):
        return verify_evidence([evidence_item], self.analysis)[0]["status"]

    def test_correct_frame_and_time(self):
        self.assertEqual(self.status_of({"frame": 10, "timestamp": self.frame_10_time}), "ok")

    def test_clock_part_only_is_accepted(self):
        self.assertEqual(self.status_of({"frame": 10, "timestamp": self.frame_10_time.split(" ")[1]}), "ok")

    def test_wrong_time(self):
        self.assertEqual(self.status_of({"frame": 10, "timestamp": "2001-01-01 00:00:00.000000"}), "time-mismatch")
        self.assertEqual(self.status_of({"frame": 10, "timestamp": "0"}), "time-mismatch")

    def test_frame_that_does_not_exist(self):
        self.assertEqual(self.status_of({"frame": 999, "timestamp": self.frame_10_time}), "missing-frame")

    def test_malformed_evidence_does_not_crash(self):
        self.assertEqual(verify_evidence(["not a dict"], self.analysis), [])
        self.assertEqual(self.status_of({"frame": "abc"}), "missing-frame")
        self.assertEqual(evidence_frame({"frame": "7"}), 7)


class LocalAnswerTest(unittest.TestCase):
    """The answers computed in Python for the question types listed in the assignment."""

    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_synthetic_capture()

    def test_slowest_request(self):
        result = local_answer("Which HTTP request was the slowest?", self.analysis)
        self.assertIn("/post", result["answer"])
        self.assertEqual(set(result["frames"]), {21, 23})

    def test_status_codes(self):
        result = local_answer("Which status codes were returned?", self.analysis)
        self.assertIn("200", result["answer"])
        self.assertIn("404", result["answer"])

    def test_requests_to_host(self):
        result = local_answer("How many requests were sent to httpbin.org?", self.analysis)
        self.assertTrue(result["answer"].startswith("3 HTTP requests"))
        self.assertEqual(result["frames"], [6, 14, 21])

    def test_hebrew_question(self):
        self.assertIsNotNone(local_answer("איזו בקשה הייתה הכי איטית?", self.analysis))

    def test_selected_stream(self):
        self.assertIsNotNone(local_answer("What happened in the selected stream?", self.analysis, selected_stream=0))
        # without a selected stream there is nothing to compute
        self.assertIsNone(local_answer("What happened in the selected stream?", self.analysis))

    def test_form_parameters(self):
        result = local_answer("What parameters were sent in the form submission (POST)?", self.analysis)
        self.assertIsNotNone(result)
        self.assertIn("custname=Ron", result["answer"])
        self.assertEqual(result["frames"], [21])

    def test_multi_segment_responses(self):
        result = local_answer("Which HTTP responses were assembled from multiple TCP segments?", self.analysis)
        self.assertIsNotNone(result)
        self.assertIn("3 TCP segments", result["answer"])

    def test_tcp_count_with_typo(self):
        result = local_answer("how many tcp requesrs are there?", self.analysis)
        self.assertIsNotNone(result)
        self.assertIn("3 TCP streams", result["answer"])

    def test_unknown_question_type(self):
        self.assertIsNone(local_answer("What is the weather today?", self.analysis))


class AskAiTest(unittest.TestCase):
    def test_unknown_provider_returns_error_instead_of_raising(self):
        result = ask_ai("hello", analyze_synthetic_capture(), provider="NoSuchProvider")
        self.assertIn("error", result)

    def test_gemini_fallback_when_model_is_overloaded_503(self):
        """If gemini-3.5-flash-lite returns 503, ask_ai automatically falls back to the next Gemini model."""
        fake_reply = MagicMock()
        fake_reply.text = json.dumps({
            "answer": "3 TCP streams and 3 HTTP requests.",
            "evidence": [{"frame": 3, "timestamp": "11:53:20.001", "field": "tcp", "explanation": "SYN"}],
            "confidence": "high",
            "uncertainty_note": "",
        })

        def side_effect(model, contents, config):
            if model == "gemini-3.5-flash-lite":
                raise genai_errors.APIError(503, {"error": {"message": "The model is overloaded."}})
            return fake_reply

        with patch("src.ai_assistant.genai.Client") as mock_client_cls:
            mock_client_cls.return_value.models.generate_content.side_effect = side_effect
            result = ask_ai(
                "how many tcp requesrs are there?",
                analyze_synthetic_capture(),
                provider="Google Gemini",
                api_key="test-key",
                model="gemini-3.5-flash-lite",
            )
        self.assertNotIn("error", result)
        self.assertIn("gemini-2.5-flash", result["provider"])
        self.assertIn("overloaded", result.get("model_note", ""))


if __name__ == "__main__":
    unittest.main()
