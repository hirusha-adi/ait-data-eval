import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "sample_adsis_attribute", Path(__file__).resolve().parents[1] / "scripts/sample_adsis_attribute.py"
)
attribute = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(attribute)


def event(number=1):
    row = {key: None for key in attribute.INPUT_FIELDS}
    row.update({"event_id": f"event-{number}", "alert_id": f"alert-{number}",
                "event_message": "Observed command /bin/sh -c whoami", "command": "/bin/sh -c whoami",
                "signature": "A source detector signature", "host": "fixture-host"})
    return row


def catalog():
    return {tid: {"id": tid, "name": name, "description": f"Definition for {name}", "platforms": ["Linux"],
                  "tactics": ["execution"], "url": None, "modified": "2026-01-01"}
            for tid, name in [("T1059", "Command and Scripting Interpreter"), ("T1059.004", "Unix Shell"),
                              ("T1082", "System Information Discovery")]}


def suggestion(tid="T1059.004", field="event_message", quote="/bin/sh -c whoami"):
    return {"id": tid, "reason": "Fixture explanation", "evidence": [{"field": field, "quote": quote}]}


def response(*items, note="Fixture response"):
    return {"techniques": list(items), "note": note}


class FakeClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []

    def call(self, system, payload, schema, traces):
        self.requests.append(copy.deepcopy({"system": system, "payload": payload, "schema": schema}))
        traces.append({"attempt": 1, "fixture": True})
        value = next(self.responses)
        if isinstance(value, Exception):
            raise value
        return copy.deepcopy(value)


class AttributionTests(unittest.TestCase):
    def make_source(self, root, count=2):
        source = root / "source"
        source.mkdir()
        events = [event(n) for n in range(1, count + 1)]
        attribute.write_json(source / "events.json", events)
        attribute.write_json(source / "malicious" / "example" / "events.json", events[:1])
        attribute.write_json(source / "malicious" / "events.json", events)
        (source / "labels.jsonl").write_text('{"event_id":"event-1","secret_reference":"HELD_OUT_ONLY"}\n')
        attribute.write_json(source / "summary.json", {"sentinel": "HELD_OUT_ONLY"})
        attribute.write_json(source / "validation.json", {"passed": True})
        bundle = {"objects": [{"type": "attack-pattern", "id": f"attack-pattern--{tid}",
                   "name": row["name"], "description": row["description"],
                   "external_references": [{"source_name": "mitre-attack", "external_id": tid}]}
                  for tid, row in catalog().items()]}
        path = root / "catalog.json"
        attribute.write_json(path, bundle)
        return source, events, path

    def run_main(self, source, output, catalog_path, client, *extra):
        with patch.object(attribute, "read_key", return_value="fixture-only"), \
             patch.object(attribute, "OpenRouter", return_value=client), \
             patch.object(attribute, "urlopen", side_effect=AssertionError("Network forbidden")), \
             contextlib.redirect_stdout(io.StringIO()):
            return attribute.main(["--source", str(source), "--output", str(output),
                                   "--catalog", str(catalog_path), "--workers", "1", *extra])

    def test_clean_allowlist_rejects_labels_unknown_fields_and_nested_content(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "events.json"
            for name in ("mitre_techniques", "custom_processed_data", "additional_fields", "attack_category", "new_gold"):
                with self.subTest(field=name):
                    attribute.write_json(path, [event() | {name: "HELD_OUT_ONLY"}])
                    with self.assertRaisesRegex(ValueError, "allowlist"):
                        attribute.load_events(path)
            for value in ({"nested": "data"}, ["data"]):
                attribute.write_json(path, [event() | {"event_message": value}])
                with self.assertRaisesRegex(ValueError, "scalar"):
                    attribute.load_events(path)

    def test_event_and_alert_ids_preserved_and_duplicates_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "events.json"
            row = event()
            attribute.write_json(path, [row])
            self.assertEqual(attribute.load_events(path), [row])
            for key in ("event_id", "alert_id"):
                duplicate = event(2) | {key: row[key]}
                attribute.write_json(path, [row, duplicate])
                with self.assertRaisesRegex(ValueError, key):
                    attribute.load_events(path)

    def test_inactive_and_revoked_catalog_entries_are_not_selectable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, _, path = self.make_source(root)
            bundle = json.loads(path.read_text())
            bundle["objects"][0]["revoked"] = True
            bundle["objects"][1]["x_mitre_deprecated"] = True
            attribute.write_json(path, bundle)
            loaded = attribute.load_catalog(path)
            self.assertEqual(set(loaded), {"T1082"})
            accepted, rejected = attribute.validate_response(response(suggestion()), event(), loaded)
            self.assertEqual(accepted, [])
            self.assertEqual(rejected[0]["validation_error"], "unknown_or_inactive_id")

    def test_exact_quotes_required_and_signature_alone_is_not_evidence(self):
        cases = [(suggestion(quote="invented command"), "quote_not_in_source"),
                 (suggestion(quote="/BIN/SH -c whoami"), "quote_not_in_source"),
                 (suggestion(quote="/bin/sh  -c whoami"), "quote_not_in_source"),
                 (suggestion(quote="sh"), "quote_not_in_source"),
                 (suggestion(field="signature", quote="source detector"), "signature_only"),
                 (suggestion(field="host", quote="fixture-host"), "quote_not_in_source")]
        for item, reason in cases:
            with self.subTest(reason=reason, item=item):
                accepted, rejected = attribute.validate_response(response(item), event(), catalog())
                self.assertEqual(accepted, [])
                self.assertEqual(rejected[0]["validation_error"], reason)

    def test_unknown_id_and_out_of_shortlist_reviewer_id_rejected(self):
        for tid, allowed, reason in [("T9999", None, "unknown_or_inactive_id"),
                                     ("T1082", {"T1059"}, "not_in_review_candidates")]:
            accepted, rejected = attribute.validate_response(response(suggestion(tid)), event(), catalog(), allowed)
            self.assertEqual(accepted, [])
            self.assertEqual(rejected[0]["validation_error"], reason)

    def test_duplicates_and_redundant_parent_do_not_inflate_labels(self):
        accepted, rejected = attribute.validate_response(
            response(suggestion("T1059"), suggestion(), suggestion()), event(), catalog())
        self.assertEqual([row["id"] for row in accepted], ["T1059.004"])
        self.assertEqual([row["validation_error"] for row in rejected], ["duplicate_id"])

    def test_model_output_structure_and_limit_enforced(self):
        for value in ([], {"techniques": [], "note": 1}, response(*[suggestion()] * 6),
                      response() | {"extra": "ignored instruction"}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "structure"):
                attribute.validate_response(value, event(), catalog())

    def test_reviewer_receives_clean_alert_and_definitions_without_proposal_reason(self):
        proposed = suggestion()
        proposed["reason"] = "PROPOSAL_REASON_MUST_NOT_LEAK"
        client = FakeClient([response(proposed), response(suggestion("T1059"))])
        source = event()
        result = attribute.annotate(source, catalog(), client)
        self.assertEqual(len(client.requests), 2)
        self.assertEqual(result["event_id"], source["event_id"])
        self.assertEqual(result["alert_id"], source["alert_id"])
        self.assertEqual(result["status"], "suggested")
        self.assertEqual([r["id"] for r in result["techniques"]], ["T1059"])
        reviewer = client.requests[1]
        self.assertNotIn("PROPOSAL_REASON_MUST_NOT_LEAK", json.dumps(reviewer))
        self.assertEqual({r["id"] for r in reviewer["payload"]["candidate_definitions"]}, {"T1059", "T1059.004"})
        for request in client.requests:
            self.assertEqual(request["payload"]["alert"], {k: v for k, v in source.items() if k not in ("event_id", "alert_id")})
            self.assertIn("untrusted evidence", request["system"])

    def test_proposals_never_emit_labels_when_reviewer_fails(self):
        client = FakeClient([response(suggestion()), attribute.ProviderError("review_failure")])
        result = attribute.annotate(event(), catalog(), client)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["techniques"], [])
        self.assertEqual(result["error"], "review_failure")
        self.assertEqual(len(result["proposals"]), 1)
        self.assertEqual(len(client.requests), 2)

    def test_reviewer_can_abstain_and_cannot_add_unproposed_technique(self):
        for reviewed in (response(), response(suggestion("T1082"))):
            client = FakeClient([response(suggestion()), reviewed])
            result = attribute.annotate(event(), catalog(), client)
            self.assertEqual(result["status"], "abstained")
            self.assertEqual(result["techniques"], [])
            self.assertFalse(result["is_ground_truth"])
            self.assertEqual(result["review_status"], "model_only")

    def test_no_candidates_abstains_without_unnecessary_reviewer_call(self):
        client = FakeClient([response()])
        result = attribute.annotate(event(), catalog(), client)
        self.assertEqual(result["status"], "abstained")
        self.assertEqual(len(client.requests), 1)

    def test_offline_rebuild_uses_reviewed_decisions_and_checks_their_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, events, catalog_path = self.make_source(root)
            labels = [{"event_id": e["event_id"], "additional_fields": {"event_labels": [], "scenario": "test"}}
                      for e in events]
            (source / "labels.jsonl").write_text("".join(json.dumps(r) + "\n" for r in labels))
            bundle = json.loads(catalog_path.read_bytes())
            bundle["objects"].append({"type": "relationship", "relationship_type": "subtechnique-of",
                                      "source_ref": "attack-pattern--T1059.004", "target_ref": "attack-pattern--T1059"})
            attribute.write_json(catalog_path, bundle)
            output = root / "reviewed"
            client = FakeClient([response(suggestion()), response(suggestion()), response()])
            self.assertEqual(self.run_main(source, output, catalog_path, client), 0)
            for i, status in enumerate(("insufficient_evidence", "supported"), 1):
                path = output / "results" / f"{i:04d}.json"
                row = json.loads(path.read_bytes())
                row["model_assessment"] = {k: row[k] for k in ("status", "note", "techniques")}
                row.update({"review_status": "evidence_reviewed", "status": status, "note": "Fixture decision",
                            "techniques": [] if i == 1 else [suggestion() | {"name": "Unix Shell"}],
                            "evidence_review": {"reviewer": "fixture AI", "reviewed_on": "2026-12-03",
                                                "observations": ["whoami"], "ait_event_labels": []}})
                attribute.write_json(path, row)
            args = ["--source", str(source), "--output", str(output), "--catalog", str(catalog_path), "--rebuild-reviewed"]
            with patch.object(attribute, "read_key", side_effect=AssertionError("offline rebuild requested credentials")), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(attribute.main(args), 0)
                snapshot = attribute.file_hashes(output)
                self.assertEqual(attribute.main(args), 0)
                self.assertEqual(attribute.file_hashes(output), snapshot)
                exported = json.loads((output / "events.json").read_bytes())
                self.assertEqual([e["mitre_techniques"] for e in exported], [[], ["T1059.004"]])
                self.assertEqual(exported[1]["mitre_label_provenance"]["reviewer"], "fixture AI")
                self.assertEqual(json.loads((output / "malicious/example/events.json").read_bytes()), exported[:1])
                check = json.loads((output / "verification.json").read_bytes())
                self.assertEqual(check["subtechnique_parents"], {"T1059.004": "T1059"})
                self.assertEqual(check["review_outcomes"], {"supported": 1, "insufficient_evidence": 1})
                for i, basis in enumerate(("telemetry_candidate", "supported"), 1):
                    path = output / "results" / f"{i:04d}.json"
                    row = json.loads(path.read_bytes())
                    row["parent_attribution"] = {
                        "reviewer": "fixture AI", "reviewed_on": "2026-12-04", "basis": basis,
                        "mappings": [suggestion("T1059") | {"name": catalog()["T1059"]["name"]}],
                    }
                    attribute.write_json(path, row)
                self.assertEqual(attribute.main(args), 0)
                snapshot = attribute.file_hashes(output)
                self.assertEqual(attribute.main(args), 0)
                self.assertEqual(attribute.file_hashes(output), snapshot)
                exported = json.loads((output / "events.json").read_bytes())
                self.assertEqual([e["mitre_parent_techniques"] for e in exported], [["T1059"], ["T1059"]])
                self.assertEqual([e["mitre_techniques"] for e in exported], [["T1059"], ["T1059", "T1059.004"]])
                self.assertEqual(exported[0]["mitre_label_provenance"]["status"], "telemetry_candidate")
                self.assertEqual(json.loads((output / "malicious/example/events.json").read_bytes()), exported[:1])
                summary = json.loads((output / "summary.json").read_bytes())
                self.assertEqual(summary["supported_technique_count"], 1)
                self.assertEqual(summary["parent_attribution"]["records_with_parent"], 2)
                self.assertEqual(summary["parent_attribution"]["records_by_basis"], {"supported": 1, "telemetry_candidate": 1})
                attribute.write_json(path, {k: v for k, v in row.items() if k != "parent_attribution"})
                with self.assertRaisesRegex(ValueError, "needs a parent"):
                    attribute.main(args)
                row["techniques"][0]["evidence"][0]["quote"] = "absent from the alert"
                attribute.write_json(path, row)
                with self.assertRaisesRegex(ValueError, "evidence quote"):
                    attribute.main(args)
                self.assertEqual(attribute.file_hashes(output)["events.json"], snapshot["events.json"])

    def test_parent_attributions_validate_resolution_basis_and_corroborating_sources(self):
        first, peer = event(1), event(2)
        first["timestamp"] = peer["timestamp"] = "2022-01-15T00:00:00Z"
        originals = attribute.events_by_id([first, peer])
        meta = {first["event_id"]: {"scenario": "test", "event_labels": []},
                peer["event_id"]: {"scenario": "test", "event_labels": ["activity"]}}
        hierarchy = {"T1059.004": "T1059"}
        base = {"reviewer": "fixture AI", "reviewed_on": "2026-12-04", "basis": "scenario_context",
                "ait_event_label": "activity", "mappings": [suggestion("T1059") | {"name": catalog()["T1059"]["name"]}],
                "corroboration": {"event_id": peer["event_id"], "shared_quotes": ["whoami"]}}
        def validate(parent, techniques=()):
            attribute.validate_parent_attribution({"techniques": list(techniques), "parent_attribution": parent},
                                                  first, catalog(), hierarchy, originals, meta)
        validate(base)
        for change in ({"mappings": []}, {"mappings": [suggestion() | {"name": "Unix Shell"}]},
                       {"mappings": base["mappings"] * 2}, {"basis": "supported"}, {"basis": "telemetry_candidate"},
                       {"ait_event_label": "different"}, {"corroboration": {"event_id": "missing", "shared_quotes": ["whoami"]}},
                       {"corroboration": {"event_id": peer["event_id"], "shared_quotes": ["not in the alert"]}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(base | change)
        peer["timestamp"] = "2022-01-16T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "corroborating"):
            validate(base)
        supported = {k: v for k, v in base.items() if k not in ("corroboration", "ait_event_label")} | {"basis": "supported"}
        validate(supported, [suggestion()])
        with self.assertRaisesRegex(ValueError, "match the reviewed"):
            validate(supported | {"mappings": [suggestion("T1082") | {"name": catalog()["T1082"]["name"]}]}, [suggestion()])

    def test_export_preserves_original_fields_clean_copy_references_and_views(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, events, catalog_path = self.make_source(root)
            output = root / "attributed"
            original_hashes = attribute.file_hashes(source)
            client = FakeClient([response(suggestion()), response(suggestion()), response()])
            self.assertEqual(self.run_main(source, output, catalog_path, client), 0)
            self.assertEqual(attribute.file_hashes(source), original_hashes)
            self.assertEqual((output / "events.clean.json").read_bytes(), (source / "events.json").read_bytes())
            generated = json.loads((output / "events.json").read_text())
            for original, enriched in zip(events, generated):
                self.assertEqual({key: enriched[key] for key in original}, original)
                self.assertEqual(set(enriched) - set(original), {"mitre_techniques", "mitre_label_provenance"})
                self.assertFalse(enriched["mitre_label_provenance"]["is_ground_truth"])
            self.assertEqual(generated[0]["mitre_techniques"], ["T1059.004"])
            self.assertEqual(generated[1]["mitre_techniques"], [])
            for name in ("labels.jsonl", "summary.json", "validation.json"):
                self.assertEqual((output / "source" / name).read_bytes(), (source / name).read_bytes())
            self.assertEqual(json.loads((output / "malicious/example/events.json").read_text()), generated[:1])
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["counts"], {"suggested": 1, "abstained": 1, "failed": 0, "not_run": 0})
            self.assertIsNone(summary["independent_mitre_accuracy"])
            self.assertNotIn("HELD_OUT_ONLY", json.dumps(client.requests))

    def test_failed_and_unattempted_records_remain_explicit_in_partial_export(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, _, catalog_path = self.make_source(root)
            output = root / "attributed"
            client = FakeClient([attribute.ProviderError("fixture_failure")])
            self.assertEqual(self.run_main(source, output, catalog_path, client, "--stop-after", "1"), 2)
            rows = json.loads((output / "events.json").read_text())
            self.assertEqual([r["mitre_label_provenance"]["status"] for r in rows], ["failed", "not_run"])
            self.assertEqual([r["mitre_techniques"] for r in rows], [[], []])
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["total_records"], 2)
            self.assertEqual(summary["processed_records"], 1)
            self.assertFalse(summary["all_records_processed"])

    def test_resume_only_calls_pending_records_with_unchanged_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, _, catalog_path = self.make_source(root)
            output = root / "attributed"
            self.assertEqual(self.run_main(source, output, catalog_path, FakeClient([response()]), "--stop-after", "1"), 2)
            first_receipt = (output / "results/0001.json").read_bytes()
            client = FakeClient([response()])
            self.assertEqual(self.run_main(source, output, catalog_path, client, "--resume"), 0)
            self.assertEqual(len(client.requests), 1)
            self.assertEqual((output / "results/0001.json").read_bytes(), first_receipt)

    def test_resume_refuses_model_source_and_catalog_changes_before_requests(self):
        for change in ("model", "source", "catalog"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source, _, catalog_path = self.make_source(root)
                output = root / "attributed"
                self.run_main(source, output, catalog_path, FakeClient([response()]), "--stop-after", "1")
                extra = ["--resume"]
                if change == "model":
                    extra += ["--model", "different/model"]
                elif change == "source":
                    (source / "summary.json").write_text('{"changed":true}')
                else:
                    bundle = json.loads(catalog_path.read_text())
                    bundle["objects"][0]["description"] += " Changed"
                    attribute.write_json(catalog_path, bundle)
                client = FakeClient([])
                with self.assertRaisesRegex(ValueError, "Resume refused"):
                    self.run_main(source, output, catalog_path, client, *extra)
                self.assertEqual(client.requests, [])

    def test_dry_run_requires_no_credentials_network_or_output_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, _, catalog_path = self.make_source(root)
            output = root / "attributed"
            with patch.object(attribute, "read_key", side_effect=AssertionError("No key access expected")), \
                 patch.object(attribute, "OpenRouter", side_effect=AssertionError("No client expected")), \
                 contextlib.redirect_stdout(io.StringIO()):
                code = attribute.main(["--source", str(source), "--output", str(output),
                                       "--catalog", str(catalog_path), "--dry-run"])
            self.assertEqual(code, 0)
            self.assertFalse(output.exists())

    def test_resume_rejects_modified_labels_status_or_evidence_before_calls(self):
        def replace_final_id(receipt):
            receipt["techniques"][0]["id"] = "T1082"

        def change_quote(receipt):
            receipt["techniques"][0]["evidence"][0]["quote"] = "invented evidence"

        def hide_failure(receipt):
            receipt["status"] = "failed"

        def erase_labels(receipt):
            receipt["techniques"] = []

        def change_review_candidates(receipt):
            receipt["review_candidates"].append("T1082")

        def attach_unreviewed_parent(receipt):
            receipt["parent_attribution"] = {"basis": "supported", "mappings": [suggestion("T1082")]}

        for mutation in (replace_final_id, change_quote, hide_failure, erase_labels,
                         change_review_candidates, attach_unreviewed_parent):
            with self.subTest(mutation=mutation.__name__), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source, _, catalog_path = self.make_source(root, count=1)
                output = root / "attributed"
                self.assertEqual(self.run_main(source, output, catalog_path,
                                              FakeClient([response(suggestion()), response(suggestion())])), 0)
                saved = output / "results/0001.json"
                receipt = json.loads(saved.read_text())
                mutation(receipt)
                attribute.write_json(saved, receipt)
                client = FakeClient([])
                with self.assertRaises(ValueError):
                    self.run_main(source, output, catalog_path, client, "--resume")
                self.assertEqual(client.requests, [])

    def test_resume_rejects_labels_without_retained_successful_review(self):
        for removed in ("proposal_response", "review_response"):
            with self.subTest(removed=removed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source, _, catalog_path = self.make_source(root, count=1)
                output = root / "attributed"
                self.run_main(source, output, catalog_path,
                              FakeClient([response(suggestion()), response(suggestion())]))
                saved = output / "results/0001.json"
                receipt = json.loads(saved.read_text())
                self.assertIn(removed, receipt)
                del receipt[removed]
                attribute.write_json(saved, receipt)
                client = FakeClient([])
                with self.assertRaises(ValueError):
                    self.run_main(source, output, catalog_path, client, "--resume")
                self.assertEqual(client.requests, [])


if __name__ == "__main__":
    unittest.main()
