import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("sample_adsis", Path(__file__).resolve().parents[1] / "scripts/sample_adsis.py")
sample = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sample)


def event(number, scenario="fox", detector="wazuh", group=None, signature="Example"):
    row = {key: None for key in sample.INPUT_FIELDS}
    row.update({
        "event_id": f"event-{number}", "timestamp": "2022-01-01T00:00:00Z",
        "event_message": f"Original evidence{number}", "host": "host", "signature": signature,
        "attack_category": "reconnaissance", "mitre_techniques": ["T1078"], "tactics": ["persistence"],
        "additional_fields": {"scenario": scenario, "detector": detector, "event_labels": ["dirb"], "raw_message_group_id": group or f"message-{number}", "secret_new_label": "held out"},
        "custom_processed_data": {"parent_techniques": [{"id": "T1078"}]},
    })
    return row


class SamplingTests(unittest.TestCase):
    def write_source(self, folder, rows):
        path = folder / "events.jsonl"
        path.write_text("".join(sample.packed(row) + "\n" for row in rows))
        return path

    def test_selection_deterministic_and_independent_of_source_order(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            rows = [event(n, scenario=f"scenario{n % 4}", detector=f"detector{n % 2}") for n in range(100)]
            path = self.write_source(folder, rows)
            first, _ = sample.select_records(path, 12, "seed", len(rows))
            self.write_source(folder, list(reversed(rows)))
            second, _ = sample.select_records(path, 12, "seed", len(rows))
            self.assertEqual(first, second)
            self.assertEqual(len({row["event_id"] for row in first}), 12)

    def test_rare_category_preserves_all_records_without_padding(self):
        with tempfile.TemporaryDirectory() as temp:
            rows = [event(n, group="shared") for n in range(17)]
            path = self.write_source(Path(temp), rows)
            selected, stats = sample.select_records(path, 30, "seed", 17)
            self.assertEqual({r["event_id"] for r in selected}, {r["event_id"] for r in rows})
            self.assertEqual(stats["shortfall"], 13)
            self.assertEqual(stats["distinct_message_groups"], 1)

    def test_message_diversity_survives_a_large_repeated_message_population(self):
        with tempfile.TemporaryDirectory() as temp:
            rows = [event(n, group="common") for n in range(1000)]
            rows += [event(n) for n in range(1000, 1040)]
            selected, stats = sample.select_records(self.write_source(Path(temp), rows), 30, "seed", len(rows))
            self.assertEqual(len(selected), 30)
            self.assertEqual(stats["distinct_message_groups"], 30)
            self.assertEqual(stats["reused_message_group_records"], 0)

    def test_scenarios_and_detectors_receive_turns_before_repeated_strata(self):
        with tempfile.TemporaryDirectory() as temp:
            rows = [event(f"{scenario}-{detector}-{n}", scenario, detector, signature=f"signature{n}") for scenario in ("fox", "shaw", "wilson") for detector in ("aminer", "wazuh") for n in range(20)]
            selected, stats = sample.select_records(self.write_source(Path(temp), rows), 6, "seed", len(rows))
            self.assertEqual(stats["scenario_counts"], {"fox": 2, "shaw": 2, "wilson": 2})
            self.assertEqual(stats["detector_counts"], {"aminer": 3, "wazuh": 3})

    def test_input_allowlist_removes_labels_and_keeps_original_evidence(self):
        original = event(1)
        original["future_gold_field"] = "must never be submitted"
        clean = sample.clean_input(original)
        self.assertEqual(set(clean), set(sample.INPUT_FIELDS) | {"alert_id"})
        self.assertFalse(sample.HELD_OUT_FIELDS & clean.keys())
        self.assertEqual(clean["event_message"], original["event_message"])
        self.assertEqual(clean["alert_id"], original["event_id"])

    def test_wrong_source_count_and_insufficient_unique_ids_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_source(Path(temp), [event(1)])
            with self.assertRaisesRegex(ValueError, "count mismatch"):
                sample.select_records(path, 30, "seed", 2)
            self.write_source(Path(temp), [event(1), event(1)])
            with self.assertRaisesRegex(ValueError, "unique source event IDs"):
                sample.select_records(path, 30, "seed", 2)

    def test_build_keeps_inputs_and_labels_joinable_and_hashes_outputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, output = root / "corpus_full", root / "corpus_adsis"
            source.mkdir()
            groups = {"malicious/reconnaissance": [event(n) for n in range(8)], "legitimate": [event(100)], "uncertain": [event(200)]}
            for name, rows in groups.items():
                folder = source / name
                folder.mkdir(parents=True)
                self.write_source(folder, rows)
            (source / "summary.json").write_text(json.dumps({"validation_passed": True, "category_counts": {"reconnaissance": 8}, "classification_counts": {"legitimate": 1, "uncertain": 1}}))
            with contextlib.redirect_stdout(io.StringIO()):
                summary = sample.build(source, output, 3, "seed")
            inputs = json.loads((output / "events.json").read_text())
            labels = [json.loads(line) for line in (output / "labels.jsonl").read_text().splitlines()]
            self.assertEqual(len(inputs), 5)
            self.assertEqual([row["event_id"] for row in inputs], [row["event_id"] for row in labels])
            for row, label in zip(inputs, labels):
                self.assertEqual(row, sample.clean_input(label))
            for name, digest in summary["input_files_sha256"].items():
                self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), digest)
            self.assertNotIn("labels.jsonl", summary["input_files_sha256"])
            self.assertEqual(summary["labels_file_sha256"], hashlib.sha256((output / "labels.jsonl").read_bytes()).hexdigest())
            for name in groups:
                expected_ids = summary["groups"][name]["event_ids"]
                self.assertEqual([row["event_id"] for row in json.loads((output / name / "events.json").read_text())], expected_ids)
            with self.assertRaises(FileExistsError):
                sample.build(source, output, 3, "seed")

    def test_unvalidated_source_is_rejected_without_output_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "full"
            source.mkdir()
            (source / "summary.json").write_text(json.dumps({"validation_passed": False}))
            with self.assertRaisesRegex(ValueError, "independently validated"):
                sample.build(source, root / "sample")
            self.assertFalse((root / "sample").exists())


if __name__ == "__main__":
    unittest.main()
