import unittest
from copy import deepcopy
from html import unescape
from pathlib import Path
from tempfile import TemporaryDirectory

from security_audit.__main__ import json_text, load_json, prepare_review, run_demo, run_scan
from security_audit.audit import render_report, scan_path
from security_audit.review import sample_review, validate_review
from security_audit.scanner import scan_source


class WorkflowTests(unittest.TestCase):
    def test_demo_scans_both_languages_and_validates_review(self):
        with TemporaryDirectory() as folder:
            output = Path(folder)
            self.assertEqual(run_demo(output), 0)
            before = load_json(output / "before" / "agent-packet.json")
            after = load_json(output / "after" / "agent-packet.json")
            review = load_json(output / "review.json")
            self.assertEqual(len(before["findings"]), 6)
            self.assertEqual(after["findings"], [])
            self.assertEqual(len(review["reviews"]), 6)
            validate_review(before, review)

    def test_source_names_comments_and_literals_stay_out_of_agent_packet(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "private_project_name.py").write_text(
                '# COMMENT_CANARY_8427\napi_key = "CREDENTIAL_CANARY_8427"\n', encoding="utf-8",
            )
            result = scan_path(root)
            self.assertEqual(len(result.packet["findings"]), 1)
            self.assertIn("private_project_name.py", unescape(render_report(result)))
            for marker in ("private_project_name.py", "COMMENT_CANARY_8427", "CREDENTIAL_CANARY_8427"):
                self.assertNotIn(marker, repr(result.packet))

    def test_bad_encoding_and_python_syntax_are_reported_as_skipped(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "broken.py").write_bytes(b"def invalid(:\n")
            (root / "undecodable.java").write_bytes(b"\xff")
            self.assertEqual(run_scan(root, root / "results"), 2)
            packet = load_json(root / "results" / "agent-packet.json")
            self.assertEqual(packet["coverage"], {"candidate": 2, "scanned": 0, "skipped": 2})

    def test_review_rejects_unknown_ids_extra_actions_and_changed_packet_metadata(self):
        before = Path(__file__).resolve().parents[1] / "examples" / "before"
        packet = scan_path(before).packet
        review = sample_review(packet)
        changed_id = deepcopy(review)
        changed_id["reviews"][0]["finding_id"] = "unknown"
        with self.assertRaises(ValueError):
            validate_review(packet, changed_id)

        extra_action = dict(review, tool_calls=[])
        with self.assertRaises(ValueError):
            validate_review(packet, extra_action)

        changed_packet = deepcopy(packet)
        changed_packet["findings"][0]["title"] = "UNTRUSTED_TITLE"
        with self.assertRaises(ValueError):
            validate_review(changed_packet, review)

    def test_review_loader_rejects_duplicate_json_keys(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "review.json"
            path.write_text('{"reviews": [], "reviews": [], "denied_requests": []}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_json(path)

    def test_prepare_review_rejects_untrusted_packet_fields(self):
        before = Path(__file__).resolve().parents[1] / "examples" / "before"
        packet = scan_path(before).packet
        with TemporaryDirectory() as folder:
            root = Path(folder)
            packet_path = root / "packet.json"
            output = root / "request.md"
            packet_path.write_text(json_text(packet), encoding="utf-8")
            prepare_review(packet_path, output, "triage")
            request = output.read_text(encoding="utf-8")
            self.assertIn(packet["findings"][0]["id"], request)
            self.assertNotIn("demo-hardcoded-credential-001", request)

            packet["findings"][0]["title"] = "UNTRUSTED_MARKER"
            packet_path.write_text(json_text(packet), encoding="utf-8")
            with self.assertRaises(ValueError):
                prepare_review(packet_path, output, "triage")
            self.assertEqual(output.read_text(encoding="utf-8"), request)

    def test_scanners_ignore_comment_lookalikes(self):
        self.assertEqual(scan_source("python", '# api_key = "example"'), [])
        self.assertEqual(scan_source("java", '// Cipher.getInstance("AES/ECB/PKCS5Padding");'), [])


if __name__ == "__main__":
    unittest.main()
