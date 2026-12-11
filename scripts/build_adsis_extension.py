"""Build the extended ADSIS export offline from its source rows and numbered reviews."""

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil

from adsis_extended_stats import BASES, CLASSES, classification, report
from adsis_extension_metadata import write_metadata
from adsis_extension_sources import write_source_reports
from sample_adsis import clean_input, message_group
from sample_adsis_attribute import attack_parents, digest, event_attributions, load_catalog, packed, validate_receipt, write_json
from select_adsis_extension import QUOTAS, source_reference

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
            row = source_reference(row)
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
        return isinstance(quote, str) and len(quote.strip()) >= 4 and any(
            isinstance(clean.get(key), str) and quote in clean[key] for key in fields)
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
        parent = receipt["parent_attribution"]
        evidence_review = receipt["evidence_review"]
        require(parent["model"] == evidence_review["model"] == "gpt-6" and
                parent["reviewed_on"] == evidence_review["reviewed_on"] == DATE, f"{eid}: inconsistent review provenance")
        require(decision["basis"] in {"ait_event_label", "evidence_review"}, f"{eid}: unknown classification basis")
        if decision["basis"] == "ait_event_label":
            require(c == "malicious" and meta["event_labels"] and decision["attack_category"] in meta["all_attack_categories"],
                    f"{eid}: cited native classification is absent")
        if "ait_event_label" in parent:
            require(parent["basis"] == "scenario_context" and parent["ait_event_label"] in meta["event_labels"],
                    f"{eid}: cited native attack step is absent")
        expected_specific = {m["id"] for m in mappings if m["basis"] == "supported" and not any(
            other.get("parent_id") == m["id"] and other["basis"] == "supported" for other in mappings)}
        actual_specific = {m["id"] for m in receipt["techniques"]}
        require(actual_specific == expected_specific and len(actual_specific) == len(receipt["techniques"])
                and all(m["basis"] == "supported" for m in receipt["techniques"]), f"{eid}: inconsistent supported mappings")
        require(receipt["status"] == ("supported" if actual_specific else "insufficient_evidence"),
                f"{eid}: inconsistent supported outcome")
        for m in parent["mappings"]:
            if m["id"] in actual_specific:
                require(m in receipt["techniques"], f"{eid}: conflicting decisions for {m['id']}")
    for m in mappings:
        tid = m["id"]
        require(tid in catalog and m["name"] == catalog[tid]["name"], f"{eid}: invalid ATT&CK name or ID {tid}")
        require(m["basis"] in BASES and m["reason"].strip() and m["evidence"], f"{eid}: missing reason, evidence, or basis for {tid}")
        if "." in tid:
            require(m["parent_id"] == tid.split(".")[0] and m["parent_id"] in ids, f"{eid}: missing parent for {tid}")
        for span in m["evidence"]:
            require(quoted(span["quote"], [span["field"]]), f"{eid}: invalid quote for {tid}: {span!r}")
    return sum(len(m["evidence"]) for m in mappings)


def build(output, catalog_path, catalog, verify_selection=False, data_dir=Path("data"), adsis=Path("../ADSIS")):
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
    files = sorted((output / "results").glob("*.json"))
    require([p.name for p in files] == [f"{i:04d}.json" for i in range(1, len(sources) + 1)], "Missing or extra numbered results")
    events, receipts = [], []
    for i, (source, path) in enumerate(zip(sources, files)):
        receipt = read_json(path)
        if i < n:
            require(path.read_bytes() == (BASE / "results" / path.name).read_bytes(), f"{path}: inherited receipt changed")
            validate_receipt(receipt, clean_input(source), catalog)
            event = old[i]
        else:
            event = direct_event(source, receipt)
        validate_event(event, source, receipt, catalog, i >= n)
        events.append(event)
        receipts.append(receipt)
    all_ids = {tid for e in events for tid in e["mitre_techniques"]}
    parent_relationships = attack_parents(catalog_path, catalog, all_ids)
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
    write_source_reports(output, sources, events, n, FULL, BASE, data_dir, adsis, verify_selection)
    write_metadata(output, BASE, catalog_path, catalog, events, sources, receipts, n, DATE, parent_relationships)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    parser.add_argument("--import-reviews", type=Path, help="Import detached source JSONL and direct review JSONL per detector")
    parser.add_argument("--verify-selection", action="store_true", help="Replay selection against all full-corpus alerts")
    parser.add_argument("--data-dir", type=Path, default=Path("data"), help="Original AIT JSONL and archived annotations for full verification")
    parser.add_argument("--adsis", type=Path, default=Path("../ADSIS"), help="ADSIS checkout for the offline ingestion check")
    args = parser.parse_args()
    destination = args.output.resolve()
    for protected in (BASE.resolve(), FULL.resolve(), Path("corpus_adsis").resolve()):
        require(not destination.is_relative_to(protected) and not protected.is_relative_to(destination),
                "Choose a separate output directory for the extended corpus")
    require(digest(args.catalog.read_bytes()) == read_json(BASE / "manifest.json")["catalog_sha256"], "ATT&CK catalog checksum differs")
    catalog = load_catalog(args.catalog)
    if args.import_reviews:
        import_reviews(args.import_reviews, args.output, catalog)
    build(args.output, args.catalog, catalog, args.verify_selection, args.data_dir, args.adsis)


if __name__ == "__main__":
    main()
