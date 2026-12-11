from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from adsis_extended_stats import TOOLS
from adsis_wazuh_input import prepare_record
from sample_adsis import clean_input, message_group
from select_adsis_extension import QUOTAS

BASE = ROOT / "corpus_adsis_attributed"
EXT = ROOT / "corpus_adsis_extended_attributed"


def read_file(path):
    return json.loads(path.read_bytes())


class ExtendedCorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = read_file(EXT / "events.json")
        cls.sources = list(map(json.loads, (EXT / "source/labels.jsonl").read_bytes().splitlines()))
        cls.report = (EXT / "stats.md").read_text()

    def test_inherited_evidence_and_detector_quotas(self):
        inherited = read_file(BASE / "events.json")
        self.assertEqual(self.events[:222], inherited)
        self.assertEqual(len(self.events), 500)
        self.assertEqual(len({e["alert_id"] for e in self.events}), 500)
        self.assertEqual([clean_input(r) for r in self.sources], read_file(EXT / "events.clean.json"))
        new = self.sources[222:]
        self.assertEqual(Counter(r["additional_fields"]["detector"] for r in new), QUOTAS)
        original_groups = {message_group(r) for r in self.sources[:222]}
        added_groups = {message_group(r) for r in new}
        self.assertTrue(added_groups.isdisjoint(original_groups))
        self.assertEqual(len(added_groups), 278)

    def test_alert_index_and_frequency_tables(self):
        index = [line.strip("|").strip().split(" | ") for line in self.report.splitlines() if re.match(r"^\| [0-9a-f]{64} \|", line)]
        self.assertEqual(index, [[e["alert_id"], ", ".join(e["mitre_techniques"]) or "—",
                                  TOOLS[r["additional_fields"]["detector"]]] for e, r in zip(self.events, self.sources)])
        expected = {}
        for event in self.events:
            malicious = event["classification_review"]["classification"] == "malicious"
            for m in event["mitre_attributions"]:
                counts = expected.setdefault((m["id"], m["name"]), Counter())
                counts["all"] += 1
                counts["malicious"] += malicious
                counts[m["basis"]] += 1
        actual = {}
        for line in self.report.splitlines():
            if re.match(r"^\| T\d{4}(?:\.\d{3})? \|", line):
                tid, name, *counts = line.strip("| ").split(" | ")
                self.assertNotIn((tid, name), actual)
                actual[tid, name] = list(map(int, counts))
        self.assertEqual(actual, {key: [c[k] for k in ("all", "malicious", "supported", "scenario_context", "telemetry_candidate")]
                                  for key, c in expected.items()})

    def test_review_partitions_and_receipts(self):
        receipts = list(map(json.loads, (EXT / "annotations.jsonl").read_bytes().splitlines()))
        self.assertEqual(len(self.events), len(receipts))
        for i, (event, receipt) in enumerate(zip(self.events, receipts), 1):
            path = Path("results") / f"{i:04d}.json"
            self.assertEqual(receipt, read_file(EXT / path))
            self.assertEqual(receipt["event_id"], event["event_id"])
            if i <= 222:
                self.assertEqual((EXT / path).read_bytes(), (BASE / path).read_bytes())
            for m in event["mitre_attributions"]:
                self.assertTrue(m["evidence"] and m["reason"].strip())
                for q in m["evidence"]:
                    self.assertIn(q["quote"], event[q["field"]])
        for c in ("legitimate", "malicious", "uncertain"):
            group = [e for e in self.events if e["classification_review"]["classification"] == c]
            self.assertEqual(group, read_file(EXT / c / "events.json"))
        for path in (EXT / "malicious").glob("*/events.json"):
            self.assertEqual(read_file(path), [e for e in self.events if e["classification_review"]["attack_category"] == path.parent.name])

    def test_original_summary_semantics_and_verification(self):
        receipts = list(map(json.loads, (EXT / "annotations.jsonl").read_bytes().splitlines()))
        summary = read_file(EXT / "summary.json")
        verification = read_file(EXT / "verification.json")
        self.assertLessEqual(read_file(BASE / "summary.json").keys(), summary.keys())
        self.assertLessEqual(read_file(BASE / "verification.json").keys(), verification.keys())
        specific = Counter(m["id"] for r in receipts for m in r["techniques"])
        all_ids = Counter(t for e in self.events for t in e["mitre_techniques"])
        self.assertEqual(summary["technique_counts"], specific)
        self.assertEqual(summary["all_technique_counts"], all_ids)
        self.assertEqual(summary["attributions"]["assignments"], sum(all_ids.values()))
        self.assertEqual(summary["supported_technique_count"], sum(specific.values()))
        self.assertEqual(summary["api_requests"], sum(len(r.get("calls", [])) for r in receipts))
        for name, checksum in verification["output_sha256"].items():
            self.assertEqual(checksum, hashlib.sha256((EXT / name).read_bytes()).hexdigest(), name)

    def test_ingestion_files_keep_source_messages_and_attributions(self):
        validation = read_file(EXT / "source/validation.json")
        self.assertEqual(validation["representative_original_rows_checked"], len(self.events))
        self.assertEqual(validation["official_annotation_references_checked"], len(self.events))
        for name, canonical in (("clean", read_file(EXT / "events.clean.json")), ("attributed", self.events)):
            prepared = read_file(EXT / "adsis" / f"{name}.json")
            self.assertEqual(prepared, [prepare_record(row) for row in canonical])
            compound = []
            for before, after in zip(canonical, prepared):
                if "wazuh_full_log" in after:
                    compound.append(before["event_id"])
                    self.assertEqual(before["event_message"], after["wazuh_full_log"])
                    self.assertEqual(before["event_message"], " ".join(after["wazuh_audit_records"]))
                    self.assertEqual(after["event_message"], after["wazuh_audit_records"][0])
                    self.assertEqual(before.get("mitre_attributions"), after.get("mitre_attributions"))
            checked = validation["adsis_offline_compatibility"][name]
            self.assertEqual(checked["compound_audit_alerts"], compound)
            self.assertEqual(checked["prepared_records_parsed"], len(canonical))
            self.assertEqual(checked["original_event_message_preserved_count"], len(canonical))


if __name__ == "__main__":
    unittest.main()
