"""Record sampling coverage, verify frozen source records, and exercise ADSIS ingestion offline."""

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

from adsis_extension_provenance import check_originals
from adsis_wazuh_input import prepare_record
from sample_adsis import HELD_OUT_FIELDS, clean_input, message_group
from sample_adsis_attribute import digest, write_json
from select_adsis_extension import QUOTAS, select, source_reference


def file_digest(path):
    return digest(path.read_bytes())


def adsis_compatibility(adsis, sources, events, inputs):
    sys.path.insert(0, str(adsis.resolve()))
    try:
        from adsis.pipeline.phase1_normalization import NormalizationAgent
        from adsis.utils.rag.mitre_attribution import source_mitre_ids, source_mitre_mapping_present
    finally:
        sys.path.pop(0)

    # JSON input takes the deterministic parse branch. The constructor sets up an unrelated language model.
    normalizer = NormalizationAgent.__new__(NormalizationAgent)
    counts = {}
    for name, records in [("clean", [clean_input(r) for r in sources]), ("attributed", events)]:
        mapped = 0
        wrapped = []
        canonical_errors = []
        prepared_records = json.loads((inputs / f"{name}.json").read_bytes())
        if len(records) != len(prepared_records):
            raise ValueError(f"Inconsistent number of alerts in the ADSIS {name} input")
        for row, prepared in zip(records, prepared_records):
            compound = "wazuh_audit_records" in prepared
            try:
                norm = normalizer.normalize(row)
            except ValueError as error:
                if not compound or str(error) != "Multiple Linux audit records must be parsed separately":
                    raise
                canonical_errors.append(row["alert_id"])
            if compound:
                wrapped.append(row["alert_id"])
                norm = normalizer.normalize(prepared)
                if (norm["payload"].get("wazuh_full_log") != row["event_message"] or
                        norm["payload"].get("wazuh_audit_records") != prepared["wazuh_audit_records"] or
                        " ".join(prepared["wazuh_audit_records"]) != row["event_message"]):
                    raise ValueError(f"Compound audit evidence was lost in ADSIS for {row['alert_id']}")
            elif prepared != row:
                raise ValueError(f"Unexpected change in ADSIS {name} input for {row['alert_id']}")
            payload = norm["payload"]
            expected = set(row.get("mitre_techniques", []))
            if (norm["normalization"]["method"] != "parsed" or norm["alert_id"] != row["alert_id"]
                    or payload["event_id"] != row["event_id"] or payload["event_message"] != prepared["event_message"]
                    or set(source_mitre_ids(norm)) != expected or source_mitre_mapping_present(norm) != bool(expected)):
                raise ValueError(f"ADSIS normalized {name} alert {row['alert_id']} inconsistently")
            mapped += bool(expected)
        counts[name] = {"records_checked": len(records), "canonical_records_parsed": len(records) - len(canonical_errors),
                        "canonical_parser_rejections": canonical_errors, "compound_audit_alerts": wrapped,
                        "prepared_records_parsed": len(records), "stable_alert_id_preserved_count": len(records),
                        "original_event_message_preserved_count": len(records), "source_mitre_mapping_present_count": mapped,
                        "records_without_source_mapping": len(records) - mapped}
    revision = subprocess.run(["git", "-C", str(adsis), "rev-parse", "HEAD"], capture_output=True, text=True)
    if revision.returncode == 0:
        counts["adsis_commit"] = revision.stdout.strip()
    return counts


def write_source_reports(output, sources, events, inherited, full, base, data_dir, adsis, verify):
    target = output / "source"
    inputs = output / "adsis"
    write_json(inputs / "clean.json", [prepare_record(clean_input(s)) for s in sources])
    write_json(inputs / "attributed.json", [prepare_record(e) for e in events])
    labels_sha = file_digest(target / "labels.jsonl")
    clean_sha = file_digest(output / "events.clean.json")
    attributed_sha = file_digest(output / "events.json")
    source_summary_path = full / "summary.json"
    full_summary = json.loads(source_summary_path.read_bytes())
    source_sha = file_digest(source_summary_path)
    input_hashes = {"clean_sha256": clean_sha, "attributed_sha256": attributed_sha,
                    "prepared_clean_sha256": file_digest(inputs / "clean.json"),
                    "prepared_attributed_sha256": file_digest(inputs / "attributed.json")}
    validation_path = target / "validation.json"
    previous = json.loads(validation_path.read_bytes()) if validation_path.exists() else {}
    snapshot = previous.get("upstream_verification", {})
    ingest = previous.get("adsis_offline_compatibility", {})
    if verify:
        partition_counts = {}
        selected = select(full, base, verify_records=sources, partition_counts=partition_counts)
        actual = [source_reference(row) for rows in selected.values() for row in rows]
        if actual != sources[inherited:] or partition_counts != full_summary["classification_counts"]:
            raise ValueError("Full partition counts or frozen selection differ from the upstream corpus")
        snapshot = {
            **check_originals(sources, data_dir, full),
            "labels_file_sha256": labels_sha, "source_summary_sha256": source_sha,
            "full_category_partition_rows_streamed_for_source_membership": sum(partition_counts.values()),
            "held_out_labels_exact_full_source_equality": True,
        }
        ingest = {**adsis_compatibility(adsis, sources, events, inputs), **input_hashes}
    elif snapshot.get("labels_file_sha256") != labels_sha or snapshot.get("source_summary_sha256") != source_sha:
        snapshot = {}
    if any(ingest.get(k) != sha for k, sha in input_hashes.items()):
        ingest = {}

    meta = [r["additional_fields"] for r in sources]
    classifications = Counter(m["classification"] for m in meta)
    scenarios = Counter(m["scenario"] for m in meta)
    detectors = Counter(m["detector"] for m in meta)
    native = Counter(label for m in meta for label in m["event_labels"])
    groups = {}
    for category, available in full_summary["category_counts"].items():
        groups[f"malicious/{category}"] = {"available": available}
    for group in ("legitimate", "uncertain"):
        groups[group] = {"available": full_summary["classification_counts"][group]}

    for key, info in groups.items():
        matching = [r for r in sources if (key.split("/")[1] in r["additional_fields"]["all_attack_categories"]
                    if "/" in key else r["additional_fields"]["classification"] == key)]
        info.update(selected=len(matching), scenario_counts=Counter(r["additional_fields"]["scenario"] for r in matching),
                    detector_counts=Counter(r["additional_fields"]["detector"] for r in matching),
                    native_event_label_counts=Counter(l for r in matching for l in r["additional_fields"]["event_labels"]),
                    signature_counts=Counter(r["signature"] for r in matching), event_ids=[r["event_id"] for r in matching])
        info["distinct_message_groups"] = len({message_group(r) for r in matching})
        info["reused_message_group_records"] = len(matching) - info["distinct_message_groups"]

    additions = Counter(m["detector"] for m in meta[inherited:])
    validation = {
        "valid": True, "error_count": 0, "errors": [],
        "unique_records": len(sources), "unique_alert_ids": len(sources), "classification_counts": classifications,
        "inherited_source_rows_matched": inherited, "added_by_detector": additions,
        "distinct_new_message_groups": len({message_group(r) for r in sources[inherited:]}),
        "new_message_groups_already_in_base": len({message_group(r) for r in sources[inherited:]} & {message_group(r) for r in sources[:inherited]}),
        "global_distinct_raw_message_groups": len({message_group(r) for r in sources}),
        "global_scenario_counts": scenarios, "global_detector_counts": detectors, "global_native_label_counts": native,
        "clean_input_field_count": len(clean_input(sources[0])),
        "groups": {k: {f: v for f, v in g.items() if f not in {"event_ids", "signature_counts"}} for k, g in groups.items()},
    }
    if snapshot:
        validation["upstream_verification"] = snapshot
        for key in ("selected_source_provenance_references_checked", "official_annotation_references_checked",
                    "representative_original_rows_checked", "held_out_labels_exact_full_source_equality",
                    "full_category_partition_rows_streamed_for_source_membership"):
            validation[key] = snapshot[key]
    if ingest:
        validation["adsis_offline_compatibility"] = ingest
    write_json(validation_path, validation)
    write_json(target / "summary.json", {
        "schema_version": 1, "dataset": "AIT Alert Data Set", "source_corpus": full.name,
        "source_summary_sha256": source_sha, "available_unique_alerts": full_summary["unique_event_count"],
        "inherited": inherited, "added": len(sources) - inherited, "total_records": len(sources),
        "total_unique_records": len(sources), "added_by_detector": additions, "requested_additions_by_detector": QUOTAS,
        "selection_method": "Preserve the original sample, then round-robin source groups, scenarios and label/signature combinations within detector quotas.",
        "selection_memory_bound": "The additions retain the 16 lowest SHA-256 event IDs per detector, source group, scenario, label set and signature.",
        "classification_counts": classifications, "source_classification_counts": classifications,
        "source_detector_counts": detectors, "source_scenario_counts": scenarios, "groups": groups,
        "input_fields": list(clean_input(sources[0])), "held_out_fields": sorted(HELD_OUT_FIELDS),
        "labels_file": "labels.jsonl", "labels_file_sha256": labels_sha,
        "input_files_sha256": {"events.clean.json": clean_sha}, "mitre_ground_truth_available": False,
        "classification_note": "Source classes and labels precede the per-alert evidence review. Reviewed memberships are in the parent directory.",
        "validation": "validation.json",
    })
