"""Write the extended review reports using the original attributed export's metric definitions."""

from collections import Counter
import json
from pathlib import Path

from adsis_extended_stats import CLASSES, classification, describe
from sample_adsis import clean_input
from sample_adsis_attribute import digest, write_json


def file_sha(path):
    return digest(path.read_bytes())


def check(condition, message):
    if not condition:
        raise ValueError(message)


def json_lines(path):
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


def verify_views(output, base, events):
    """Each inherited view path must exist with exactly its ordered reviewed memberships."""
    expected_paths = {p.relative_to(base) for p in base.rglob("events.json")} - {Path("events.json")}
    actual_paths = {p.relative_to(output) for p in output.rglob("events.json")} - {Path("events.json")}
    check(actual_paths == expected_paths, "Extended class or category view paths differ from the original export")
    views = {}
    for rel in sorted(actual_paths):
        group = [e for e in events if classification(e) == rel.parts[0]]
        if len(rel.parts) == 3:
            group = [e for e in group if e["classification_review"]["attack_category"] == rel.parts[1]]
        check(json.loads((output / rel).read_bytes()) == group, f"Reviewed view differs from canonical alerts: {rel}")
        views[rel.as_posix()] = len(group)
    return views


def verify_related_events(events, sources, receipts):
    """Replay the explicit peer references emitted by the original review."""
    by_id = {e["event_id"]: e for e in events}
    scenarios = {r["event_id"]: r["additional_fields"]["scenario"] for r in sources}
    related_quotes = 0
    for event, receipt in zip(events, receipts):
        eid = event["event_id"]

        def peer_for(link):
            other = link["event_id"]
            check(other != eid and other in by_id and scenarios[other] == scenarios[eid],
                  f"Invalid corroborating event on {eid}")
            return by_id[other]

        for link in receipt["evidence_review"].get("corroboration", []):
            peer = peer_for(link)
            quote = link["shared_quote"]
            check(quote and quote in peer["event_message"] and quote in event["event_message"], f"Corroboration quote differs on {eid}")
            if link.get("same_timestamp"):
                check(peer["timestamp"] == event["timestamp"], f"Corroboration timestamp differs on {eid}")
        link = receipt["parent_attribution"].get("corroboration")
        if link:
            peer = peer_for(link)
            for quote in link["shared_quotes"]:
                check(quote and quote in peer["event_message"] and quote in event["event_message"], f"Parent corroboration differs on {eid}")
        for mapping in event["mitre_attributions"]:
            link = mapping.get("related_event")
            if link:
                peer = peer_for(link)
                check(link["quote"] and link["quote"] in peer["event_message"] and
                      any(m["id"] == mapping["id"] and m["basis"] == "supported" for m in peer["mitre_attributions"]),
                      f"Related technique evidence differs on {eid}")
                related_quotes += 1
    return related_quotes


def write_metadata(output, base, catalog_path, catalog, events, sources, receipts, inherited_count,
                   reviewed_on, parent_relationships):
    """Call after the inherited provider receipts, field evidence, and ATT&CK relationships have been validated."""
    original = receipts[:inherited_count]
    direct = receipts[inherited_count:]
    check(json_lines(output / "source/labels.jsonl") == sources, "Frozen source labels differ from rebuild inputs")
    check(json_lines(output / "annotations.jsonl") == receipts, "Exported annotations differ from numbered receipts")
    check(json.loads((output / "events.json").read_bytes()) == events, "Canonical export differs from reviewed events")
    clean_bytes = (json.dumps([clean_input(s) for s in sources], indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    check((output / "events.clean.json").read_bytes() == clean_bytes, "Clean export differs from the projection of frozen source rows")
    views = verify_views(output, base, events)
    related_quotes = verify_related_events(events, sources, receipts)

    source_dir = output / "source"
    source_hashes = {p.name: file_sha(p) for p in sorted(source_dir.glob("*")) if p.is_file()}
    inherited_manifest = json.loads((base / "manifest.json").read_bytes())
    catalog_sha = file_sha(catalog_path)
    check(catalog_sha == inherited_manifest["catalog_sha256"], "Extended catalog differs from inherited catalog")
    check(all("model_assessment" in r and r["calls"] for r in original), "Missing inherited provider trace")
    check(all(r.get("review_method") == "direct_evidence_review" and not r.get("calls") for r in direct),
          "Unexpected provider trace in a direct evidence review")
    script_dir = Path(__file__).resolve().parent
    scripts = ("adsis_wazuh_input.py", "build_adsis_extension.py", "select_adsis_extension.py", "adsis_extension_metadata.py",
               "adsis_extension_sources.py", "adsis_extension_provenance.py", "adsis_extended_stats.py",
               "sample_adsis_attribute.py", "sample_adsis.py", "prepare_dataset.py")
    script_hashes = {f"scripts/{name}": file_sha(script_dir / name) for name in scripts}
    manifest = {
        "schema_version": 2, "source": "source", "source_files": source_hashes,
        "base_corpus": base.name, "base_commit": "2eb003863e255e7c27a45353dea62e30173ec88b",
        "base_events_sha256": file_sha(base / "events.json"),
        "source_labels_sha256": source_hashes["labels.jsonl"],
        "attack_catalog": "Enterprise ATT&CK v19.2", "catalog_path": "../ADSIS/rag_data/mitre_enterprise_raw.json",
        "catalog_sha256": catalog_sha, "active_techniques": len(catalog), "reviewed_on": reviewed_on,
        "inherited_reviews": len(original), "direct_reviews": len(direct),
        "model": "gpt-6", "direct_reviewer_model": "gpt-6", "new_provider_proposal_requests": 0,
        "inherited_provider_model": inherited_manifest["model"], "inherited_manifest_sha256": file_sha(base / "manifest.json"),
        "selection_script": "scripts/select_adsis_extension.py", "rebuild_script": "scripts/build_adsis_extension.py",
        "script_sha256": script_hashes["scripts/build_adsis_extension.py"], "script_hashes": script_hashes,
    }
    write_json(output / "manifest.json", manifest)
    saved_manifest = json.loads((output / "manifest.json").read_bytes())
    check(all(file_sha(source_dir / name) == expected for name, expected in saved_manifest["source_files"].items()),
          "Frozen source files differ from manifest")

    parent_ids = Counter(t for e in events for t in e["mitre_parent_techniques"])
    parent_summary = {
        "records_with_parent": sum(bool(e["mitre_parent_techniques"]) for e in events),
        "assignments": sum(parent_ids.values()), "technique_counts": dict(sorted(parent_ids.items())),
        "records_by_basis": dict(sorted(Counter(r["parent_attribution"]["basis"] for r in receipts).items())),
    }
    counts = Counter({c: 0 for c in CLASSES})
    counts.update(map(classification, events))
    transition = {c: Counter(classification(e) for e in events if e["classification_review"]["source_classification"] == c)
                  for c in CLASSES}
    decisions = {"records": len(events), "counts": counts, "source_to_reviewed": transition}
    specific = [m for r in receipts for m in r["techniques"]]
    outcomes = Counter(r["status"] for r in receipts)
    summary_counts = describe(events)
    all_ids = Counter(t for e in events for t in e["mitre_techniques"])
    proposals = [r["model_assessment"] for r in original]
    calls = [call for r in original for call in r["calls"]]
    usage = {k: sum((c.get("usage") or {}).get(k, 0) or 0 for c in calls)
             for k in ("prompt_tokens", "completion_tokens", "total_tokens", "cost")}
    event_hashes = {name: file_sha(output / name) for name in sorted({"events.clean.json", "events.json", *views})}
    models = Counter(e["mitre_label_provenance"]["model"] for e in events)
    malicious = [e for e in events if classification(e) == "malicious"]
    summary = {
        "total_records": len(events), "processed_records": len(receipts), "created_at": reviewed_on, "reviewed_on": reviewed_on,
        "all_records_processed": len(events) == len(receipts), "labels_are": "model_attributions",
        "classification_review": decisions,
        "attack_category_counts": Counter(e["classification_review"]["attack_category"] for e in malicious),
        "parent_attribution": parent_summary, "attributions": summary_counts, "added_alerts": describe(events[inherited_count:]),
        "attribution_models": models, "counts": outcomes, "records_with_a_subtechnique": sum(
            any("." in tid for tid in e["mitre_techniques"]) for e in events),
        "supported_technique_count": len(specific), "technique_counts": dict(sorted(Counter(m["id"] for m in specific).items())),
        "all_technique_counts": dict(sorted(all_ids.items())), "independent_mitre_accuracy": None,
        "model_counts": Counter(r["status"] for r in proposals), "suggested_technique_count": sum(len(r["techniques"]) for r in proposals),
        "api_requests": len(calls), "provider_reported_usage": usage,
        "provider_review_scope": {"inherited_receipts": len(original), "direct_reviews_without_provider_requests": len(direct)},
        "source_unchanged": True, "output_hashes": event_hashes, "config": manifest,
    }
    write_json(output / "summary.json", summary)

    all_quotes = sum(len(m["evidence"]) for e in events for m in e["mitre_attributions"])
    malicious_sizes = [len(e["mitre_techniques"]) for e in malicious]
    additional_detectors = Counter(s["additional_fields"]["detector"] for s in sources[inherited_count:])
    output_hashes = {**event_hashes, **{name: file_sha(output / name) for name in
                     ("annotations.jsonl", "stats.md", "adsis/clean.json", "adsis/attributed.json")}}
    used_children = {tid: parent_relationships[tid] for tid in sorted(all_ids) if "." in tid}
    write_json(output / "verification.json", {
        "status": "passed", "reviewed_on": reviewed_on, "records": len(events), "inherited_events_matched": inherited_count,
        "inherited_receipts_byte_identical": inherited_count, "original_model_receipts_replayed": len(original),
        "direct_reviews_validated": len(direct), "unique_alert_ids": len({e["alert_id"] for e in events}),
        "detector_additions_checked": additional_detectors, "active_attack_ids_checked": len(all_ids),
        "attributions": summary_counts, "attribution_models": models, "parent_attribution": parent_summary,
        "malicious_alerts": {"records": len(malicious), "records_with_multiple_ids": sum(n > 1 for n in malicious_sizes),
                             "minimum_ids": min(malicious_sizes, default=0), "maximum_ids": max(malicious_sizes, default=0),
                             "records_by_basis": Counter(e["mitre_label_provenance"]["status"] for e in malicious)},
        "classification_review": decisions, "review_outcomes": outcomes, "supported_technique_assignments": len(specific),
        "technique_evidence_quotes_checked": sum(len(m["evidence"]) for m in specific),
        "attribution_evidence_quotes_checked": all_quotes, "related_event_quotes_checked": related_quotes,
        "classification_evidence_quotes_checked": sum(len(r["classification_review"]["evidence"]) for r in receipts),
        "review_observation_quotes_checked": sum(len(r["evidence_review"]["observations"]) for r in receipts),
        "subtechnique_parents": used_children, "alternate_views": views, "source_files_match_manifest": True,
        "clean_copy_byte_identical": True, "clean_copy_reference": "Allowlisted ADSIS projection of source/labels.jsonl",
        "catalog_sha256": catalog_sha, "events_sha256": event_hashes["events.json"], "annotations_sha256": output_hashes["annotations.jsonl"],
        "summary_sha256": file_sha(output / "summary.json"), "output_sha256": output_hashes,
        "scope": "Frozen source identities, inherited provider outputs, direct review receipts, evidence quotes, catalog relationships and exported views.",
    })
