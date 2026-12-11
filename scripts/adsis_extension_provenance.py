"""Replay selected AIT source references against original detector files and annotations."""

from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile

from prepare_dataset import checked_annotation, digest_file, host_mapping, merge_events, normalize, projection


def read_references(sources, full_dir):
    """Include all occurrences of a selected ID so merged source labels can be reproduced."""
    by_file = defaultdict(dict)
    counts = Counter()
    with (full_dir / "source_rows.jsonl").open("rb") as stream:
        for line in stream:
            ref = json.loads(line)
            eid = ref["event_id"]
            if eid not in sources:
                continue
            name, number = ref["source_file"], ref["source_line"]
            if number in by_file[name]:
                raise ValueError(f"Duplicate provenance reference at {name}:{number}")
            if ref["classification"] != sources[eid]["additional_fields"]["classification"]:
                raise ValueError(f"{eid}: classification differs in source_rows.jsonl")
            by_file[name][number] = ref
            counts[eid] += 1
    for eid, source in sources.items():
        meta = source["additional_fields"]
        location = by_file[meta["original_file"]].get(meta["original_line"])
        if not location or location["event_id"] != eid or counts[eid] != meta["occurrence_count"]:
            raise ValueError(f"{eid}: representative location or occurrence count differs in source_rows.jsonl")
    return by_file


def check_originals(sources, data_dir, full_dir=None):
    """Verify frozen source rows, native labels and all contributing raw-file references."""
    data_dir = Path(data_dir)
    full_dir = Path(full_dir) if full_dir is not None else data_dir.parent / "corpus_full"
    selected = {source["event_id"]: source for source in sources}
    if len(selected) != len(sources):
        raise ValueError("Repeated source event ID in the sample")
    by_file = read_references(selected, full_dir)
    original_files = json.loads((full_dir / "summary.json").read_bytes())["source_files"]
    original_hashes = {source["path"]: source["sha256"] for source in original_files}
    annotations = data_dir / "annotations"
    artifacts = json.loads((annotations / "sources.json").read_bytes())["artifacts"]
    artifact_hashes = {Path(a["path"]).relative_to("data/annotations"): a["sha256"] for a in artifacts}
    scenarios = sorted({source["additional_fields"]["scenario"] for source in sources})
    for relative in [Path("alerts_csv.zip"), *(Path("server_configs") / f"{s}.yaml" for s in scenarios)]:
        if digest_file(annotations / relative) != artifact_hashes[relative]:
            raise ValueError(f"Annotation artifact checksum mismatch: {relative}")

    merged = {}
    official_representatives = official_occurrences = occurrences = 0
    with zipfile.ZipFile(annotations / "alerts_csv.zip") as archive:
        for scenario in scenarios:
            hosts = host_mapping(annotations / "server_configs" / f"{scenario}.yaml")
            with archive.open(f"alerts_csv/{scenario}_alerts.txt") as csv_file:
                rows = csv.reader(io.TextIOWrapper(csv_file, encoding="utf-8"))
                if next(rows) != ["time", "name", "ip", "host", "short", "time_label", "event_label"]:
                    raise ValueError(f"Unexpected annotation header for {scenario}")
                index = 0
                for kind in ("wazuh", "aminer"):
                    filename = f"{scenario}_{kind}.json"
                    required = by_file[filename]
                    checksum = hashlib.sha256()
                    with (data_dir / filename).open("rb") as raw_file:
                        for line_number, raw in enumerate(raw_file, 1):
                            checksum.update(raw)
                            # AIT's CSV omits these Wazuh alerts. It orders the remaining
                            # Wazuh rows before the AMiner rows in each scenario.
                            omitted = kind == "wazuh" and b"The average number" in raw
                            if not omitted:
                                index += 1
                                native = next(rows, None)
                                if native is None:
                                    raise ValueError(f"Annotation stream ended early at {filename}:{line_number}")
                            if line_number not in required:
                                continue
                            ref = required[line_number]
                            eid = ref["event_id"]
                            location = f"{filename}:{line_number}"
                            alert = json.loads(raw)
                            projected = projection(alert, kind, hosts)
                            annotation = None if omitted else checked_annotation(native, projected, location)
                            expected_reference = (None, None, None) if omitted else (index, annotation["event_label"], annotation["time_label"])
                            if (ref["annotation_index"], ref["event_label"], ref["time_label"]) != expected_reference:
                                raise ValueError(f"{location}: source provenance differs from the official annotation")
                            row = normalize(alert, kind, scenario, projected, annotation, filename, line_number)
                            if row["event_id"] != eid:
                                raise ValueError(f"{location}: original detector row normalizes to a different event ID")
                            merged[eid] = merge_events(merged[eid], row) if eid in merged else row
                            occurrences += 1
                            if annotation:
                                official_occurrences += 1
                                representative = selected[eid]["additional_fields"]
                                if (filename, line_number) == (representative["original_file"], representative["original_line"]):
                                    official_representatives += 1
                    if checksum.hexdigest() != original_hashes[filename]:
                        raise ValueError(f"Original detector file checksum mismatch: {filename}")
                if next(rows, None) is not None:
                    raise ValueError(f"Official annotation rows left over for {scenario}")

    for eid, expected in selected.items():
        if eid not in merged:
            raise ValueError(f"{eid}: original source row missing")
        reproduced = merged[eid]
        # The attributed corpus omits these two obsolete fields from its labels sidecar.
        reproduced["additional_fields"].pop("mitre_ground_truth_available")
        reproduced["custom_processed_data"].pop("review_required")
        if expected != reproduced:
            raise ValueError(f"{eid}: re-normalized original source evidence or merged labels differ")

    return {
        "selected_source_provenance_references_checked": len(selected),
        "representative_original_rows_checked": len(merged),
        "official_annotation_references_checked": official_representatives,
        "original_detector_occurrences_checked": occurrences,
        "official_annotation_occurrences_checked": official_occurrences,
    }
