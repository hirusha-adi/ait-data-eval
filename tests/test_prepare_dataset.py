import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SPEC = importlib.util.spec_from_file_location("prepare_dataset", Path(__file__).resolve().parents[1] / "scripts" / "prepare_dataset.py")
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)


def alert():
    return {
        "rule": {"description": "Example", "id": "1", "level": 3,
                 "mitre": {"id": ["T1078"], "technique": ["Valid Accounts"]}},
        "agent": {"ip": "10.0.0.1"},
        "predecoder": {"timestamp": "Jan 15 02:32:32"},
        "location": "/var/log/syslog", "full_log": "original log",
    }


class PreparationTests(unittest.TestCase):
    def test_attack_event_label_overrides_false_positive_window(self):
        self.assertEqual(prepare.classify({"event_label": "dnsteal", "time_label": "false_positive"})[0], "malicious")

    def test_unmatched_window_is_unknown_and_unmatched_background_is_candidate(self):
        self.assertEqual(prepare.classify({"event_label": "-", "time_label": "dirb"})[0], "uncertain")
        self.assertEqual(prepare.classify({"event_label": "-", "time_label": "false_positive"})[0], "legitimate")
        self.assertEqual(prepare.classify(None)[0], "uncertain")

    def test_join_refuses_same_time_wrong_description_or_host(self):
        projected = (1642213952.1, "Wazuh: Example", "10.0.0.1", "mail")
        good = ["1642213952", "Wazuh: Example", "10.0.0.1", "mail", "X", "false_positive", "-"]
        self.assertEqual(prepare.checked_annotation(good, projected, "fixture")["event_label"], "-")
        for field in range(4):
            wrong = good.copy()
            wrong[field] += "wrong"
            with self.assertRaisesRegex(ValueError, "alignment failed"):
                prepare.checked_annotation(wrong, projected, "fixture")

    def test_unknown_attack_label_is_not_silently_background(self):
        projected = (1642213952, "Wazuh: Example", "10.0.0.1", "mail")
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            prepare.checked_annotation(["1642213952", "Wazuh: Example", "10.0.0.1", "mail", "X", "false_positive", "new_label"], projected, "fixture")

    def test_event_clock_comes_from_original_log_not_processing_time(self):
        row = alert()
        row["@timestamp"] = "2023-08-20T00:00:00Z"
        self.assertEqual(prepare.wazuh_epoch(row), 1642213952)
        row.pop("predecoder")
        row["location"] = "/var/log/audit/audit.log"
        row["full_log"] = "type=USER_ACCT msg=audit(1642213952.987:123): pid=1"
        self.assertEqual(prepare.wazuh_epoch(row), 1642213952)

    def test_dedup_preserves_detector_decisions_and_merges_mirrored_sources(self):
        raw = alert()
        projected = prepare.projection(raw, "wazuh", {"10.0.0.1": "mail"})
        background = {"event_label": "-", "time_label": "false_positive"}
        a = prepare.normalize(raw, "wazuh", "fox", projected, background, "fox_wazuh.json", 1)
        raw["location"] = "/var/log/mail.info"
        b = prepare.normalize(raw, "wazuh", "fox", projected, {"event_label": "dnsteal", "time_label": "false_positive"}, "fox_wazuh.json", 2)
        self.assertEqual(a["event_id"], b["event_id"])
        merged = prepare.merge_events(a, b)
        self.assertEqual(merged["additional_fields"]["classification"], "malicious")
        self.assertEqual(merged["additional_fields"]["occurrence_count"], 2)
        self.assertEqual(merged["additional_fields"]["all_sources"], ["/var/log/mail.info", "/var/log/syslog"])
        self.assertTrue(merged["additional_fields"]["duplicate_label_conflict"])
        self.assertEqual(merged["mitre_techniques"], [])
        self.assertEqual(merged["additional_fields"]["source_mitre_annotations"][0]["id"], ["T1078"])
        raw["rule"]["id"] = "another-rule"
        c = prepare.normalize(raw, "wazuh", "fox", projected, background, "fox_wazuh.json", 3)
        self.assertNotEqual(b["event_id"], c["event_id"])

    def test_chunk_byte_limit_includes_utf8_commas_brackets_and_newlines(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "chunks"
            row = {"event_id": "1", "timestamp": "2022-01-01T00:00:00Z", "event_message": "éé"}
            packed = prepare.compact(row)
            limit = len(packed.encode()) + 5
            writer = prepare.ChunkWriter(root, limit)
            writer.add(row, packed)
            writer.add(row, packed)
            writer.close()
            chunks = sorted(root.glob("2022-01*.json"))
            self.assertEqual(len(chunks), 2)
            for path in chunks:
                self.assertEqual(path.stat().st_size, limit)
                self.assertEqual(json.loads(path.read_text()), [row])
            with self.assertRaisesRegex(ValueError, "Single event"):
                prepare.ChunkWriter(Path(temp) / "small", limit - 1).add(row, packed)

    def test_normalized_endpoints_separate_ports_without_breaking_ipv6(self):
        self.assertEqual(prepare.endpoint("91.189.95.85:80", None), ("91.189.95.85", 80))
        self.assertEqual(prepare.endpoint("[2001:db8::1]:443", None), ("2001:db8::1", 443))
        self.assertEqual(prepare.endpoint("2001:db8::1", "443"), ("2001:db8::1", 443))
        self.assertEqual(prepare.endpoint("91.189.95.85:80", "8080"), ("91.189.95.85", 8080))
        self.assertEqual(prepare.endpoint(None, None), (None, None))
        raw = alert()
        raw["data"] = {"srcip": "10.0.0.5", "dstip": "91.189.95.85:80"}
        projected = prepare.projection(raw, "wazuh", {"10.0.0.1": "mail"})
        normalized = prepare.normalize(raw, "wazuh", "fox", projected, None, "fox_wazuh.json", 1)
        self.assertEqual(normalized["destination_ip"], "91.189.95.85")
        self.assertEqual(normalized["destination_port"], 80)


if __name__ == "__main__":
    unittest.main()
