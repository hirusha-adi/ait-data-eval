"""Checks for failures that can silently corrupt an evaluation benchmark."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from scripts.validate_results import CORE_FIELDS, validate_results


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.data = self.root / "data"
        self.results = self.root / "results"
        self.data.mkdir()
        raw = b"".join(json.dumps({"raw": index}).encode() + b"\n" for index in range(5))
        (self.data / "test_wazuh.json").write_bytes(raw)
        self.events = {
            "malicious": [self.event("m1", "malicious", occurrences=2)],
            "legitimate": [self.event("l1", "legitimate"), self.event("l2", "legitimate")],
            "uncertain": [self.event("u1", "uncertain")],
        }
        for partition, events in self.events.items():
            self.jsonl(f"{partition}/events.jsonl", events)
            self.json(f"{partition}/summary.json", {"event_count": len(events)})
        self.jsonl("malicious/reconnaissance/events.jsonl", self.events["malicious"])
        self.json("legitimate/events-split/2022-01-part-001.json", self.events["legitimate"])
        self.references = []
        for line, (event_id, partition) in enumerate([
            ("m1", "malicious"), ("m1", "malicious"),
            ("l1", "legitimate"), ("l2", "legitimate"), ("u1", "uncertain")
        ], 1):
            self.references.append({
                "source_file": "test_wazuh.json", "source_line": line,
                "event_id": event_id, "classification": partition,
                "annotation_index": line, "event_label": "service_scan" if partition == "malicious" else "-",
                "time_label": "false_positive" if partition == "legitimate" else "attack",
            })
        self.jsonl("source_rows.jsonl", self.references)
        self.json("summary.json", {
            "source_raw_event_count": 5, "unique_event_count": 4, "duplicates_removed": 1,
            "classification_counts": {"malicious": 1, "legitimate": 2, "uncertain": 1},
            "source_files": [{"path": "test_wazuh.json", "rows": 5, "sha256": hashlib.sha256(raw).hexdigest()}],
        })

    @staticmethod
    def event(event_id, classification, occurrences=1):
        row = {key: None for key in CORE_FIELDS}
        row.update({
            "event_id": event_id,
            "timestamp": "2022-01-01T00:00:00Z", "event_message": f"event {event_id}",
            "mitre_techniques": [], "tactics": [],
            "custom_processed_data": {"parent_techniques": [], "child_techniques": [], "review_required": True},
            "additional_fields": {"occurrence_count": occurrences, "classification": classification,
                "original_file": "test_wazuh.json", "original_line": {"m1": 1, "l1": 3, "l2": 4, "u1": 5}[event_id],
                "all_attack_categories": ["reconnaissance"] if classification == "malicious" else []},
        })
        return row

    def json(self, name, value):
        path = self.results / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    def jsonl(self, name, rows):
        path = self.results / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def check_invalid(self, fragment, **kwargs):
        report = validate_results(self.results, self.data, **kwargs)
        self.assertFalse(report["valid"])
        self.assertTrue(any(fragment in error for error in report["errors"]), report)

    def test_valid_fixture_conserves_raw_duplicates_and_partitions(self):
        report = validate_results(self.results, self.data)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["counts"]["source_rows"], 5)
        self.assertEqual(report["counts"]["unique_event_count"], 4)

    def test_duplicate_ids_across_partitions_are_rejected(self):
        self.events["uncertain"][0]["event_id"] = "m1"
        self.jsonl("uncertain/events.jsonl", self.events["uncertain"])
        self.check_invalid("duplicate or overlapping event_id")

    def test_duplicate_source_reference_cannot_mask_an_omitted_raw_row(self):
        self.references[1]["source_line"] = 1
        self.jsonl("source_rows.jsonl", self.references)
        self.check_invalid("duplicate raw source row")

    def test_category_copy_must_match_entire_canonical_event(self):
        altered = dict(self.events["malicious"][0], event_message="altered text")
        self.jsonl("malicious/reconnaissance/events.jsonl", [altered])
        self.check_invalid("differs from canonical malicious event")

    def test_category_membership_cannot_be_omitted(self):
        self.jsonl("malicious/reconnaissance/events.jsonl", [])
        self.check_invalid("Category membership missing")

    def test_chunks_must_preserve_within_month_order(self):
        self.json("legitimate/events-split/2022-01-part-001.json", list(reversed(self.events["legitimate"])))
        self.check_invalid("chunk conservation/order mismatch")

    def test_chunk_ceiling_is_enforced(self):
        self.check_invalid("chunk exceeds", max_chunk_bytes=10)

    def test_detector_mitre_metadata_cannot_be_promoted(self):
        self.events["uncertain"][0]["mitre_techniques"] = ["T1078"]
        self.jsonl("uncertain/events.jsonl", self.events["uncertain"])
        self.check_invalid("promotes detector metadata")

    def test_custom_processed_techniques_must_remain_empty(self):
        self.events["malicious"][0]["custom_processed_data"]["child_techniques"] = ["T1110.001"]
        self.jsonl("malicious/events.jsonl", self.events["malicious"])
        self.check_invalid("must be empty")

    def test_occurrence_count_must_match_full_provenance(self):
        self.events["uncertain"][0]["additional_fields"]["occurrence_count"] = 2
        self.jsonl("uncertain/events.jsonl", self.events["uncertain"])
        self.check_invalid("occurrence_count 2 differs from provenance count 1")

    def test_changed_source_file_is_detected(self):
        with (self.data / "test_wazuh.json").open("ab") as handle:
            handle.write(b'{"extra": true}\n')
        self.check_invalid("source SHA-256 differs")

    def test_malformed_jsonl_is_reported(self):
        (self.results / "uncertain/events.jsonl").write_text("{broken}\n", encoding="utf-8")
        self.check_invalid("malformed row")

    def test_jointly_wrong_partition_and_sidecar_class_cannot_pass(self):
        self.references[4]["event_label"] = "service_scan"
        self.jsonl("source_rows.jsonl", self.references)
        self.check_invalid("differs from merged original labels malicious")

    def test_category_requires_support_from_original_positive_label(self):
        for reference in self.references[:2]:
            reference["event_label"] = "dnsteal"
        self.jsonl("source_rows.jsonl", self.references)
        self.check_invalid("Provenance attack category")

    def test_unannotated_source_rows_cannot_be_assumed_legitimate(self):
        self.references[2]["annotation_index"] = None
        self.jsonl("source_rows.jsonl", self.references)
        self.check_invalid("differs from merged original labels uncertain")

    def add_annotation_archive(self):
        folder = self.data / "annotations"
        folder.mkdir()
        content = "time,name,ip,host,short,time_label,event_label\n"
        content += "".join(f"0,example,127.0.0.1,host,W,{row['time_label']},{row['event_label']}\n" for row in self.references)
        with zipfile.ZipFile(folder / "alerts_csv.zip", "w") as archive:
            archive.writestr("alerts_csv/test_alerts.txt", content)

    def test_annotation_archive_references_are_checked(self):
        self.add_annotation_archive()
        report = validate_results(self.results, self.data)
        self.assertTrue(report["valid"], report)
        self.assertTrue(report["annotation_archive_checked"])
        self.assertEqual(report["counts"]["annotation_references"], 5)

    def test_sidecar_label_forgery_is_detected_against_archive(self):
        self.add_annotation_archive()
        self.references[0]["event_label"] = "dnsteal"
        self.jsonl("source_rows.jsonl", self.references)
        self.check_invalid("do not match official archive")

    def test_representative_reference_must_point_to_its_own_source_row(self):
        self.events["uncertain"][0]["additional_fields"]["original_line"] = 3
        self.jsonl("uncertain/events.jsonl", self.events["uncertain"])
        self.check_invalid("representative reference does not map to its event_id")

    def test_packed_ip_and_port_are_rejected_in_normalized_ip_field(self):
        self.events["uncertain"][0]["destination_ip"] = "91.189.95.85:80"
        self.jsonl("uncertain/events.jsonl", self.events["uncertain"])
        self.check_invalid("invalid destination_ip")

    def test_ports_must_be_valid_integers(self):
        self.events["uncertain"][0]["destination_port"] = "80"
        self.jsonl("uncertain/events.jsonl", self.events["uncertain"])
        self.check_invalid("destination_port must be null or an integer")

    def run_cli(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "validate_results.py"
        return subprocess.run([
            sys.executable, str(script), "--results", str(self.results),
            "--data-root", str(self.data), "--output", str(self.results / "validation.json"),
        ], capture_output=True, text=True, check=False)

    def test_cli_records_successful_report_in_generated_summary(self):
        completed = self.run_cli()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        report = json.loads((self.results / "validation.json").read_text())
        summary = json.loads((self.results / "summary.json").read_text())
        self.assertTrue(report["valid"])
        self.assertEqual(summary["validation_passed"], report["valid"])
        self.assertEqual(summary["validation_report"], "validation.json")

    def test_cli_clears_stale_success_after_failed_validation(self):
        summary = json.loads((self.results / "summary.json").read_text())
        summary["validation_passed"] = True
        self.json("summary.json", summary)
        self.references[0]["source_line"] = 2
        self.jsonl("source_rows.jsonl", self.references)
        completed = self.run_cli()
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        report = json.loads((self.results / "validation.json").read_text())
        summary = json.loads((self.results / "summary.json").read_text())
        self.assertFalse(report["valid"])
        self.assertEqual(summary["validation_passed"], report["valid"])


if __name__ == "__main__":
    unittest.main()
