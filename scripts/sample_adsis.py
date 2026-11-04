#!/usr/bin/env python3
"""Select deterministic, diverse ADSIS inputs with evaluation labels held aside."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
import hashlib
import heapq
import json
from pathlib import Path
import re
import shutil
import tempfile


DEFAULT_SEED = "ait-adsis-30-v1"
INPUT_FIELDS = (
    "event_id", "timestamp", "index", "source", "sourcetype", "host",
    "source_ip", "destination_ip", "source_port", "destination_port", "username",
    "http_method", "url", "uri_path", "status_code", "command", "process",
    "parent_process", "signature", "severity", "event_message",
)
HELD_OUT_FIELDS = {
    "attack_category", "mitre_techniques", "tactics", "additional_fields",
    "custom_processed_data",
}


def packed(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def stable_rank(seed, namespace, value):
    return int.from_bytes(hashlib.sha256(packed([seed, namespace, value]).encode()).digest(), "big")


def clean_input(row):
    """An allowlist prevents new source metadata from leaking evaluation labels."""
    missing = set(INPUT_FIELDS) - row.keys()
    if missing:
        raise ValueError(f"Missing ADSIS source fields: {sorted(missing)}")
    result = {key: row[key] for key in INPUT_FIELDS}
    result["alert_id"] = result["event_id"]
    return result


def message_group(row):
    additional = row["additional_fields"]
    return additional.get("raw_message_group_id") or hashlib.sha256(packed([
        additional["scenario"], row["host"], row["event_message"],
    ]).encode()).hexdigest()


def stratum(row):
    additional = row["additional_fields"]
    return (
        additional["scenario"], additional["detector"],
        tuple(sorted(additional["event_labels"])), row["signature"],
    )


class BoundedCandidates:
    """Keep lowest-hash record IDs and message groups in one source stratum."""

    def __init__(self, count, seed):
        self.count, self.seed = count, seed
        self.rows, self.row_heap = {}, []
        self.groups, self.group_heap = {}, []

    def add(self, row):
        event_id = row["event_id"]
        rank = stable_rank(self.seed, "event", event_id)
        if event_id not in self.rows:
            if len(self.rows) < self.count:
                self.rows[event_id] = row
                heapq.heappush(self.row_heap, (-rank, event_id))
            elif rank < -self.row_heap[0][0]:
                _, removed = heapq.heapreplace(self.row_heap, (-rank, event_id))
                del self.rows[removed]
                self.rows[event_id] = row
        group = message_group(row)
        if group in self.groups:
            current = self.groups[group]
            if rank < stable_rank(self.seed, "event", current["event_id"]):
                self.groups[group] = row
            return
        group_rank = stable_rank(self.seed, "message", group)
        if len(self.groups) < self.count:
            self.groups[group] = row
            heapq.heappush(self.group_heap, (-group_rank, group))
        elif group_rank < -self.group_heap[0][0]:
            _, removed = heapq.heapreplace(self.group_heap, (-group_rank, group))
            del self.groups[removed]
            self.groups[group] = row

    def candidates(self):
        unique = {row["event_id"]: row for row in [*self.rows.values(), *self.groups.values()]}
        return sorted(unique.values(), key=lambda row: (
            stable_rank(self.seed, "event", row["event_id"]), row["event_id"],
        ))


def interleave(iterables):
    queue = deque(iter(items) for items in iterables)
    while queue:
        current = queue.popleft()
        try:
            yield next(current)
        except StopIteration:
            continue
        queue.append(current)


def fair_order(candidates, seed):
    """Balance scenarios before detectors, then native labels and signatures."""
    scenarios = defaultdict(lambda: defaultdict(dict))
    for key, rows in candidates.items():
        scenario, detector, labels, signature = key
        scenarios[scenario][detector][(labels, signature)] = rows

    def order(keys, namespace):
        return sorted(keys, key=lambda key: (stable_rank(seed, namespace, key), key))

    scenario_sequences = []
    for scenario in order(scenarios, "scenario"):
        detector_sequences = []
        for detector in order(scenarios[scenario], "detector"):
            variants = scenarios[scenario][detector]
            detector_sequences.append(interleave([variants[key] for key in order(variants, "variant")]))
        scenario_sequences.append(interleave(detector_sequences))
    yield from interleave(scenario_sequences)


def select_records(path, requested, seed, expected_count):
    reservoirs = {}
    digest, available = hashlib.sha256(), 0
    with path.open("rb") as source:
        for line_number, line in enumerate(source, 1):
            digest.update(line)
            row = json.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("event_id"), str) or not row["event_id"]:
                raise ValueError(f"Invalid source event at {path}:{line_number}")
            key = stratum(row)
            if key not in reservoirs:
                if len(reservoirs) >= 4096:
                    raise ValueError(f"Too many selection strata at {path}; increase the reviewed bound")
                reservoirs[key] = BoundedCandidates(requested, seed)
            reservoirs[key].add(row)
            available += 1
    if available != expected_count:
        raise ValueError(f"Source count mismatch for {path}: expected {expected_count}, found {available}")
    target = min(requested, available)
    candidates = {key: value.candidates() for key, value in reservoirs.items()}
    selected, ids, messages = [], set(), set()
    for require_new_message in (True, False):
        if len(selected) == target:
            break
        for row in fair_order(candidates, seed):
            if len(selected) == target:
                break
            group = message_group(row)
            if row["event_id"] in ids or (require_new_message and group in messages):
                continue
            selected.append(row)
            ids.add(row["event_id"])
            messages.add(group)
    if len(selected) != target:
        raise ValueError(f"Not enough unique source event IDs in {path}; refusing to duplicate records")
    stats = {
        "requested": requested, "available": available, "selected": len(selected),
        "shortfall": requested - len(selected), "source_sha256": digest.hexdigest(),
        "scenario_counts": dict(sorted(Counter(row["additional_fields"]["scenario"] for row in selected).items())),
        "detector_counts": dict(sorted(Counter(row["additional_fields"]["detector"] for row in selected).items())),
        "native_event_label_counts": dict(sorted(Counter(label for row in selected for label in row["additional_fields"]["event_labels"]).items())),
        "signature_counts": dict(sorted(Counter(row["signature"] for row in selected).items())),
        "distinct_message_groups": len(messages),
        "reused_message_group_records": len(selected) - len(messages),
        "event_ids": [row["event_id"] for row in selected],
    }
    return selected, stats


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def build(source, output, per_category=30, seed=DEFAULT_SEED):
    source, output = source.resolve(), output.resolve()
    if per_category < 1:
        raise ValueError("per-category must be positive")
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite sample directory: {output}")
    source_summary_bytes = (source / "summary.json").read_bytes()
    source_summary = json.loads(source_summary_bytes)
    if source_summary.get("validation_passed") is not True:
        raise ValueError("Sampling requires an independently validated full corpus")
    sources = []
    for category, count in sorted(source_summary["category_counts"].items()):
        if re.fullmatch(r"[a-z0-9_]+", category) is None:
            raise ValueError(f"Invalid category path {category!r}")
        sources.append((f"malicious/{category}", count))
    sources.extend((name, source_summary["classification_counts"][name]) for name in ("legitimate", "uncertain"))
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="." + output.name + "-building-", dir=output.parent))
    original_rows, clean_rows, groups, classification_rows = {}, {}, {}, defaultdict(dict)
    try:
        for name, count in sources:
            path = source / name / "events.jsonl"
            rows, stats = select_records(path, per_category, seed, count)
            stats["source_file"] = f"{source.name}/{name}/events.jsonl"
            stats["input_file"] = f"{name}/events.json"
            groups[name] = stats
            inputs = []
            classification = name.split("/", 1)[0]
            for row in rows:
                event_id = row["event_id"]
                if event_id in original_rows and original_rows[event_id] != row:
                    raise ValueError(f"Conflicting original records for sampled ID {event_id}")
                clean = clean_input(row)
                original_rows[event_id] = row
                clean_rows[event_id] = clean
                classification_rows[classification][event_id] = clean
                inputs.append(clean)
            write_json(stage / stats["input_file"], inputs)
            print(f"Selected {len(rows)}/{per_category} from {name} ({count:,} available)", flush=True)
        for classification, rows in classification_rows.items():
            write_json(stage / classification / "events.json", list(rows.values()))
        write_json(stage / "events.json", list(clean_rows.values()))
        with (stage / "labels.jsonl").open("w", encoding="utf-8") as labels:
            for row in original_rows.values():
                labels.write(packed(row) + "\n")
        output_hashes = {
            str(path.relative_to(stage)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(stage.rglob("*.json")) if path.is_file()
        }
        summary = {
            "schema_version": 1, "source_corpus": source.name,
            "source_summary_sha256": hashlib.sha256(source_summary_bytes).hexdigest(),
            "requested_per_category": per_category, "seed": seed,
            "selection_method": "Seeded lowest-hash record and message-group reservoirs per (scenario,detector,native labels,signature), then hierarchical round-robin across scenario/detector/label-signature; prefer distinct message groups before record-only backfill.",
            "selection_memory_bound": "At most two reservoirs of requested_per_category candidates per stratum; maximum 4096 strata per source file.",
            "groups": groups, "total_unique_records": len(clean_rows),
            "classification_counts": {key: len(value) for key, value in classification_rows.items()},
            "shortages": {key: value["shortfall"] for key, value in groups.items() if value["shortfall"]},
            "input_fields": [*INPUT_FIELDS, "alert_id"],
            "held_out_fields": sorted(HELD_OUT_FIELDS),
            "labels_file": "labels.jsonl", "input_files_sha256": output_hashes,
            "labels_file_sha256": hashlib.sha256((stage / "labels.jsonl").read_bytes()).hexdigest(),
            "mitre_ground_truth_available": False,
            "classification_note": "Malicious samples use upstream attack event labels. Legitimate samples are background candidates, not independently proven benign. Uncertain samples require review and must not be scored as benign or malicious gold. MITRE detector mappings in the held-out labels are not independent technique ground truth.",
            "validation": {
                "source_counts_match": True, "selected_event_ids_unique": True,
                "input_label_identity_match": set(clean_rows) == set(original_rows),
                "held_out_fields_absent": all(not HELD_OUT_FIELDS.intersection(row) for row in clean_rows.values()),
                "alert_ids_match_event_ids": all(row["alert_id"] == event_id for event_id, row in clean_rows.items()),
            },
        }
        write_json(stage / "summary.json", summary)
        lines = [
            "# ADSIS test samples", "",
            f"This sample contains **{len(clean_rows)} unique records**, targeting **{per_category} per category**. The source is the independently validated `{source.name}/` corpus. Selection is deterministic with seed `{seed}`.", "",
            "## Uploadable inputs", "",
            "- `events.json`: every selected record in one valid JSON array.",
            "- `malicious/events.json`: all selected malicious records.",
            "- `malicious/<category>/events.json`: one array per malicious category.",
            "- `legitimate/events.json`: background candidates.",
            "- `uncertain/events.json`: review-only cases; no binary gold classification.", "",
            "These files are alternate views of the same selection; use either the combined file or the group files to avoid testing records twice. The per-category files contain at most the requested record count and fit the ADSIS API batch limit of 50 when the default 30 is used. The combined file exceeds that API limit; use the per-category files or split it into batches of at most 50. The UI can select records from a combined array.", "",
            "Inputs preserve original event evidence and use `alert_id=event_id` for stable output joins. Classification, technique/tactic arrays, `additional_fields`, and `custom_processed_data` are removed through a field allowlist.", "",
            "## Held-out reference labels", "",
            "`labels.jsonl` contains the original selected normalized records, including classification labels, source-file/line provenance and detector annotations, keyed by `event_id`. **Do not upload this file to ADSIS or include it in prompts, queries, embeddings or retrieval indexes.** Empty MITRE arrays mean unannotated. This sample does not add independent MITRE technique ground truth.", "",
            "## Counts", "", "| Group | Available | Requested | Selected | Shortfall |", "| --- | ---: | ---: | ---: | ---: |",
        ]
        lines += [f"| `{name}` | {stats['available']:,} | {per_category} | {stats['selected']} | {stats['shortfall']} |" for name, stats in groups.items()]
        lines += ["", "Smaller categories include every available record; records are never fabricated or repeated to reach a quota. Distinct raw-message groups are preferred when enough are available. Scenario, detector, native-label and signature coverage is recorded in `summary.json` alongside source/output hashes and selected IDs.", "", "## Reproduce", "", "From the repository root, using a fresh output directory:", "", "```bash", f"python scripts/sample_adsis.py --source {source.name} --output {output.name} --per-category {per_category} --seed {seed}", "```", "", "The command refuses to overwrite an existing sample directory and makes no model or network calls."]
        (stage / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        stage.rename(output)
        return summary
    except BaseException:
        shutil.rmtree(stage)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("corpus_full"))
    parser.add_argument("--output", type=Path, default=Path("corpus_adsis"))
    parser.add_argument("--per-category", type=int, default=30)
    parser.add_argument("--seed", default=DEFAULT_SEED)
    args = parser.parse_args()
    summary = build(args.source, args.output, args.per_category, args.seed)
    print(packed({"output": str(args.output), "records": summary["total_unique_records"], "shortages": summary["shortages"]}))


if __name__ == "__main__":
    main()
