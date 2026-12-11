"""Build the extended ADSIS export offline from its source rows and numbered reviews."""

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil

from adsis_extended_stats import BASES, CLASSES, classification, describe, report
from sample_adsis import clean_input, message_group
from sample_adsis_attribute import attack_parents, digest, event_attributions, load_catalog, packed, write_json
from select_adsis_extension import QUOTAS, select

BASE = Path("corpus_adsis_attributed")
OUTPUT = Path("corpus_adsis_extended_attributed")
FULL = Path("corpus_full")
CATALOG = Path("../ADSIS/rag_data/mitre_enterprise_raw.json")
DATE = "2026-12-11"
CATEGORIES = ("account_switching", "brute_force", "data_exfiltration", "privilege_escalation", "reconnaissance", "web_attacks")


def read_json(path):
    return json.loads(path.read_bytes())


def read_lines(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream]


def write_lines(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        for value in values:
            stream.write(packed(value) + "\n")
    temporary.replace(path)


def require(condition, error):
    if not condition:
        raise ValueError(error)


def reference(row):
    row.get("custom_processed_data", {}).pop("review_required", None)
    row["additional_fields"].pop("mitre_ground_truth_available", None)
    return row


def direct_receipt(source, review, catalog):
    eid = source["event_id"]
    meta = source["additional_fields"]
    basis = review["basis"]
    classification = review["classification"]
    labels = meta["event_labels"]
    observations = review["quotes"]
    decisions = []
    for entry in review["mappings"]:
        tid = entry["id"]
        mapping = {
            "id": tid, "name": catalog[tid]["name"], "reason": entry["reason"],
            "evidence": [{"field": "event_message", "quote": q} for q in entry["quotes"]],
            "basis": entry.get("basis", basis),
        }
        decisions.append(mapping)
    parents = [m for m in decisions if "." not in m["id"]]
    children = [m for m in decisions if "." in m["id"]]
    # Keep the original receipt convention: supported specific IDs, parents, and contextual children.
    supported = [m for m in decisions if m["basis"] == "supported" and
                 not any(c["basis"] == "supported" and c["id"].startswith(m["id"] + ".") for c in children)]
    parent = {"reviewed_on": DATE, "model": "gpt-6", "basis": basis, "mappings": parents,
              "subtechniques": [m for m in children if m["basis"] != "supported"]}
    if basis == "scenario_context" and len(labels) == 1:
        parent["ait_event_label"] = labels[0]
    require(len({m["id"] for m in decisions}) == len(decisions), f"{eid}: duplicate mapping")
    return {
        "event_id": eid, "alert_id": eid, "input_sha256": digest(packed(clean_input(source)).encode()),
        "review_method": "direct_evidence_review", "status": "supported" if supported else "insufficient_evidence",
        "note": review["note"], "techniques": supported, "parent_attribution": parent,
        "evidence_review": {"model": "gpt-6", "reviewed_on": DATE, "observations": observations,
                            "ait_event_labels": labels},
        "classification_review": {
            "source_classification": meta["classification"], "classification": classification,
            "attack_category": review["category"],
            "basis": "ait_event_label" if classification == "malicious" and review["category"] in meta["all_attack_categories"] and labels else "evidence_review",
            "reason": review["classification_reason"], "evidence": observations,
        },
    }


def direct_event(source, receipt):
    parent = receipt["parent_attribution"]
    mappings = event_attributions(receipt)
    by_id = {m["id"]: m for m in [*parent["mappings"], *receipt["techniques"], *parent["subtechniques"]]}
    for mapping in mappings:
        mapping["basis"] = by_id[mapping["id"]]["basis"]
    provenance = {"source": "ai_evidence_review", "status": parent["basis"], "model": "gpt-6"}
    if "ait_event_label" in parent:
        provenance["ait_event_label"] = parent["ait_event_label"]
    return dict(clean_input(source), classification_review=receipt["classification_review"],
                mitre_parent_techniques=[m["id"] for m in parent["mappings"]],
                mitre_techniques=[m["id"] for m in mappings], mitre_attributions=mappings,
                reason=receipt["note"], mitre_label_provenance=provenance)


def import_reviews(work, output, catalog):
    base_sources = read_lines(BASE / "source/labels.jsonl")
    results = [(BASE / f"results/{n:04d}.json", None) for n in range(1, len(base_sources) + 1)]
    sources = base_sources[:]
    for detector, quota in QUOTAS.items():
        rows = read_lines(work / f"{detector}.jsonl")
        reviews = read_lines(work / f"{detector}_reviews.jsonl")
        by_id = {r["event_id"]: r for r in reviews}
        require(len(rows) == len(reviews) == len(by_id) == quota and set(by_id) == {r["event_id"] for r in rows},
                f"{detector}: selection and reviews differ")
        for row in rows:
            require(row["additional_fields"]["detector"] == detector, "Incorrect detector file")
            row = reference(row)
            receipt = direct_receipt(row, by_id[row["event_id"]], catalog)
            validate_event(direct_event(row, receipt), row, receipt, catalog, direct=True)
            sources.append(row)
            results.append((None, receipt))
    (output / "results").mkdir(exist_ok=True, parents=True)
    for n, (original, receipt) in enumerate(results, start=1):
        path = output / f"results/{n:04d}.json"
        if original:
            shutil.copyfile(original, path)
        else:
            write_json(path, receipt)
    write_lines(output / "source/labels.jsonl", sources)


def validate_event(event, source, receipt, catalog, direct):
    eid = source["event_id"]
    clean = clean_input(source)
    meta = source["additional_fields"]
    require(eid == event["event_id"] == event["alert_id"] == receipt["event_id"] == receipt["alert_id"], f"{eid}: ID mismatch")
    require(all(event[k] == v for k, v in clean.items()), f"{eid}: clean evidence mismatch")
    require(digest(packed(clean).encode()) == receipt["input_sha256"], f"{eid}: clean input hash mismatch")
    decision = event["classification_review"]
    require(decision == receipt["classification_review"] and decision["source_classification"] == meta["classification"],
            f"{eid}: source or reviewed classification mismatch")
    c = decision["classification"]
    require(c in CLASSES and (decision["attack_category"] in CATEGORIES if c == "malicious" else decision["attack_category"] is None),
            f"{eid}: invalid classification or category")
    observations = receipt["evidence_review"]["observations"]
    require(decision["reason"].strip() and event["reason"].strip() and decision["evidence"] and observations, f"{eid}: missing review evidence")
    require(receipt["evidence_review"]["ait_event_labels"] == meta["event_labels"], f"{eid}: source labels mismatch")
    def quoted(quote, fields):
        return isinstance(quote, str) and bool(quote.strip()) and any(quote in (clean[key] or "") for key in fields if isinstance(clean[key], str))
    for quote in [*observations, *decision["evidence"]]:
        require(quoted(quote, ["event_message"] if direct else clean.keys()), f"{eid}: invalid review quote {quote!r}")
    mappings = event["mitre_attributions"]
    ids = event["mitre_techniques"]
    require(ids == [m["id"] for m in mappings] and len(ids) == len(set(ids)), f"{eid}: duplicate or missing ID")
    require(event["mitre_parent_techniques"] == [tid for tid in ids if "." not in tid], f"{eid}: parent list mismatch")
    require(bool(ids) == (event["mitre_label_provenance"]["status"] in BASES), f"{eid}: basis mismatch")
    if direct:
        require(receipt.get("review_method") == "direct_evidence_review", f"{eid}: missing review method")
        require(event["mitre_label_provenance"]["status"] in (*BASES, "insufficient_evidence"), f"{eid}: unknown basis")
    for m in mappings:
        tid = m["id"]
        require(tid in catalog and m["name"] == catalog[tid]["name"], f"{eid}: invalid ATT&CK name or ID {tid}")
        require(m["basis"] in BASES and m["reason"].strip() and m["evidence"], f"{eid}: missing reason, evidence, or basis for {tid}")
        if "." in tid:
            require(m["parent_id"] == tid.split(".")[0] and m["parent_id"] in ids, f"{eid}: missing parent for {tid}")
        for span in m["evidence"]:
            require(quoted(span["quote"], [span["field"]]), f"{eid}: invalid quote for {tid}: {span!r}")
    return sum(len(m["evidence"]) for m in mappings)


def build(output, catalog_path, catalog, verify_selection=False):
    old = read_json(BASE / "events.json")
    old_sources = read_lines(BASE / "source/labels.jsonl")
    n = len(old)
    sources = read_lines(output / "source/labels.jsonl")
    extra = sources[n:]
    require(n == 222 and len(sources) == 500 and sources[:n] == old_sources, "Original source rows or corpus size changed")
    ids = [row["event_id"] for row in sources]
    require(len(ids) == len(set(ids)), "Duplicate alert IDs")
    original_groups = {message_group(r) for r in old_sources}
    new_groups = {message_group(r) for r in extra}
    require(len(new_groups) == len(extra) and new_groups.isdisjoint(original_groups), "Repeated new raw message group")
    additions = Counter(r["additional_fields"]["detector"] for r in extra)
    require(additions == QUOTAS, "Detector quotas differ")
    if verify_selection:
        selected = select(FULL, BASE)
        require([reference(r) for rows in selected.values() for r in rows] == extra, "Frozen rows differ from full-corpus selection")
    files = sorted((output / "results").glob("*.json"))
    require([p.name for p in files] == [f"{i:04d}.json" for i in range(1, len(sources) + 1)], "Missing or extra numbered results")
    events, receipts = [], []
    quotes = 0
    for i, (source, path) in enumerate(zip(sources, files)):
        receipt = read_json(path)
        if i < n:
            require(path.read_bytes() == (BASE / "results" / path.name).read_bytes(), f"{path}: inherited receipt changed")
            event = old[i]
        else:
            event = direct_event(source, receipt)
        quotes += validate_event(event, source, receipt, catalog, i >= n)
        events.append(event)
        receipts.append(receipt)
    all_ids = {tid for e in events for tid in e["mitre_techniques"]}
    attack_parents(catalog_path, catalog, all_ids)
    clean = [clean_input(r) for r in sources]
    require(clean[:n] == read_json(BASE / "events.clean.json"), "Inherited clean alerts differ")
    write_json(output / "events.clean.json", clean)
    write_json(output / "events.json", events)
    write_lines(output / "annotations.jsonl", receipts)
    for c in CLASSES:
        group = [e for e in events if classification(e) == c]
        write_json(output / c / "events.json", group)
    for cat in CATEGORIES:
        group = [e for e in events if e["classification_review"]["attack_category"] == cat]
        write_json(output / "malicious" / cat / "events.json", group)
    (output / "stats.md").write_text(report(events, sources, n), encoding="utf-8")
    source_counts = Counter(r["additional_fields"]["classification"] for r in sources)
    source_summary = {
        "dataset": "AIT Alert Data Set", "available_unique_alerts": read_json(FULL / "summary.json")["unique_event_count"],
        "inherited": n, "added": len(extra), "total_records": len(sources), "added_by_detector": additions,
        "source_classification_counts": source_counts,
        "source_detector_counts": Counter(r["additional_fields"]["detector"] for r in sources),
        "source_scenario_counts": Counter(r["additional_fields"]["scenario"] for r in sources),
    }
    write_json(output / "source/summary.json", source_summary)
    write_json(output / "source/validation.json", {
        "valid": True, "unique_alert_ids": len(set(ids)), "inherited_source_rows_matched": n,
        "distinct_new_message_groups": len(new_groups), "new_message_groups_already_in_base": len(new_groups & original_groups),
        "added_by_detector": additions,
    })
    manifest = {
        "base_corpus": BASE.name, "base_commit": "2eb003863e255e7c27a45353dea62e30173ec88b",
        "base_events_sha256": digest((BASE / "events.json").read_bytes()),
        "source_labels_sha256": digest((output / "source/labels.jsonl").read_bytes()),
        "attack_catalog": "Enterprise ATT&CK v19.2", "catalog_sha256": digest(catalog_path.read_bytes()),
        "reviewed_on": DATE, "inherited_reviews": n, "direct_reviews": len(extra),
        "direct_reviewer_model": "gpt-6", "new_provider_proposal_requests": 0,
        "selection_script": "scripts/select_adsis_extension.py", "rebuild_script": "scripts/build_adsis_extension.py",
    }
    write_json(output / "manifest.json", manifest)
    counts = {c: sum(classification(e) == c for e in events) for c in CLASSES}
    transitions = {c: dict(Counter(classification(e) for e in events if e["classification_review"]["source_classification"] == c)) for c in CLASSES}
    summary = {
        "total_records": len(events), "processed_records": len(receipts), "reviewed_on": DATE,
        "classification_review": {"counts": counts, "source_to_reviewed": transitions},
        "attack_category_counts": dict(Counter(e["classification_review"]["attack_category"] for e in events if classification(e) == "malicious")),
        "attributions": describe(events), "added_alerts": describe(events[n:]),
        "technique_counts": dict(sorted(Counter(t for e in events for t in e["mitre_techniques"]).items())),
        "independent_mitre_accuracy": None,
    }
    write_json(output / "summary.json", summary)
    write_json(output / "verification.json", {
        "status": "passed", "records": len(events), "inherited_events_matched": n, "inherited_receipts_byte_identical": n,
        "direct_reviews_validated": len(extra), "unique_alert_ids": len(set(ids)), "detector_additions_checked": additions,
        "active_attack_ids_checked": len(all_ids), "technique_evidence_quotes_checked": quotes,
        "classification_evidence_quotes_checked": sum(len(e["classification_review"]["evidence"]) for e in events),
        "output_sha256": {str(p.relative_to(output)): digest(p.read_bytes()) for p in sorted(output.rglob("*"))
                          if p.name in {"events.json", "events.clean.json", "annotations.jsonl", "stats.md"}},
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    parser.add_argument("--import-reviews", type=Path, help="Import detached source JSONL and direct review JSONL per detector")
    parser.add_argument("--verify-selection", action="store_true", help="Replay selection against all full-corpus alerts")
    args = parser.parse_args()
    destination = args.output.resolve()
    for protected in (BASE.resolve(), FULL.resolve(), Path("corpus_adsis").resolve()):
        require(not destination.is_relative_to(protected) and not protected.is_relative_to(destination),
                "Choose a separate output directory for the extended corpus")
    require(digest(args.catalog.read_bytes()) == read_json(BASE / "manifest.json")["catalog_sha256"], "ATT&CK catalog checksum differs")
    catalog = load_catalog(args.catalog)
    if args.import_reviews:
        import_reviews(args.import_reviews, args.output, catalog)
    build(args.output, args.catalog, catalog, args.verify_selection)


if __name__ == "__main__":
    main()
