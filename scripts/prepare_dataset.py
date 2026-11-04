#!/usr/bin/env python3
"""Build traceable, conservatively classified AIT exports from pinned labels.

Only the Python standard library is needed. Downloaded Python source is evidence,
never imported or executed. The original data directory is read-only to this tool.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo


SCENARIOS = ("fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson")
MAX_CHUNK_BYTES = 40_000_000
LABEL_CATEGORIES = {
    "service_scan": "reconnaissance", "dns_scan": "reconnaissance",
    "wpscan": "reconnaissance", "dirb": "reconnaissance",
    "online_cracking": "brute_force", "crack_passwords": "brute_force",
    "escalated_sudo_command": "privilege_escalation",
    "attacker_change_user": "account_switching",
    "webshell_cmd": "web_attacks", "dnsteal": "data_exfiltration",
}
CLASS_RANK = {"legitimate": 0, "uncertain": 1, "malicious": 2}
CLASSIFICATION_NOTE = (
    "Malicious means matched to an upstream attack event label. Legitimate means "
    "no upstream attack event label and a false_positive time label: background "
    "candidates, not independently proven benign. Unmatched alerts inside attack "
    "windows and alerts omitted by upstream remain uncertain. No MITRE gold labels "
    "are supplied; Wazuh mappings are detector annotations kept in additional_fields."
)


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def digest_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def host_mapping(path):
    """Read just top-level host/default IPv4 entries; no YAML execution required."""
    result = {}
    host = None
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([^ #][^:]*):", line)
        if match:
            host = match[1]
        match = re.fullmatch(r"  default_ipv4_address: ([0-9.]+)", line)
        if match:
            if host is None or match[1] in result:
                raise ValueError(f"Invalid or duplicate host mapping: {path}")
            result[match[1]] = host
    if not result:
        raise ValueError(f"No host mappings: {path}")
    return result


def utc_epoch(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=timezone.utc).timestamp()


def wazuh_epoch(alert):
    """Match analyze.py's original-event clock, including its audit truncation."""
    data = alert.get("data", {})
    if data.get("timestamp"):
        return utc_epoch(data["timestamp"])
    stamp = alert.get("predecoder", {}).get("timestamp")
    if stamp:
        fmt = "%m/%d/%Y-%H:%M:%S.%f" if "/" in stamp else "%Y %b %d %H:%M:%S"
        return datetime.strptime(stamp if "/" in stamp else "2022 " + stamp, fmt).replace(tzinfo=timezone.utc).timestamp()
    message = alert["full_log"]
    name = alert["location"].rsplit("/", 1)[-1]
    if name == "audit.log":
        return float(re.search(r"audit\((\d+)", message)[1])
    if name.endswith("access.log"):
        stamp = re.search(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:[^]]+)\]", message)[1]
        return datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    if name.endswith("error.log"):
        return datetime.strptime(message[5:32], "%b %d %H:%M:%S.%f %Y").replace(tzinfo=timezone.utc).timestamp()
    if name in {"mainlog", "openvpn.log"}:
        return datetime.strptime(message[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    if name == "fast.log":
        return datetime.strptime(message[:26], "%m/%d/%Y-%H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
    if name == "eve.json":
        return utc_epoch(message[14:45])
    if name == "suricata.log":
        parts = message.split(" ")
        return datetime.strptime(parts[0] + " " + parts[2], "%d/%m/%Y %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    return datetime.strptime("2022 " + message[:15], "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def projection(alert, source_kind, hosts):
    if source_kind == "aminer":
        epoch = float(alert["LogData"]["DetectionTimestamp"][-1])
        name = alert["AnalysisComponent"]["AnalysisComponentName"]
        ip = alert["AMiner"]["ID"]
    else:
        epoch = wazuh_epoch(alert)
        name = alert["rule"]["description"]
        if not name.startswith("Suricata: "):
            name = "Wazuh: " + name
        ip = alert["agent"]["ip"]
    return epoch, name, ip, hosts[ip]


def checked_annotation(row, projected, context):
    epoch, name, ip, host = projected
    expected = [str(int(epoch)), name, ip, host]
    if row[:4] != expected or len(row) != 7:
        raise ValueError(f"Annotation alignment failed at {context}: expected {expected!r}, found {row!r}")
    if row[6] != "-" and row[6] not in LABEL_CATEGORIES:
        raise ValueError(f"Unsupported upstream event label {row[6]!r} at {context}")
    return {"short": row[4], "time_label": row[5], "event_label": row[6]}


def classify(annotation):
    if annotation is None:
        return "uncertain", "omitted_by_upstream_analysis"
    if annotation["event_label"] != "-":
        return "malicious", "upstream_event_label"
    if annotation["time_label"] == "false_positive":
        return "legitimate", "unmatched_event_outside_attack_windows"
    return "uncertain", "unmatched_event_inside_attack_window"


def first(data, *keys):
    for key in keys:
        value = data.get(key)
        if value is not None and value != "" and not isinstance(value, (list, dict)):
            return value
    return None


def endpoint(address, port):
    """Split packed Snort endpoints while leaving bare IPv6 addresses intact."""
    packed_port = None
    if isinstance(address, str):
        match = re.fullmatch(r"\[([^]]+)\]:(\d+)", address)
        if match is None and address.count(":") == 1:
            match = re.fullmatch(r"([^:]+):(\d+)", address)
        if match:
            try:
                ipaddress.ip_address(match[1])
            except ValueError:
                pass
            else:
                address, packed_port = match[1], match[2]
    candidate = port if port is not None else packed_port
    if candidate is None:
        return address, None
    try:
        candidate = int(candidate)
    except (TypeError, ValueError):
        return address, None
    return address, candidate if 0 <= candidate <= 65535 else None


def normalize(alert, source_kind, scenario, projected, annotation, source_file, source_line):
    epoch, name, agent_ip, host = projected
    classification, basis = classify(annotation)
    if source_kind == "aminer":
        component = alert["AnalysisComponent"]
        detector = "aminer"
        signature_id = str(component["AnalysisComponentIdentifier"])
        raw_lines = alert["LogData"].get("RawLogData", [])
        message = "\n".join(raw_lines)
        source = (alert["LogData"].get("LogResources") or [None])[0]
        data = {}
        source_mitre = None
        level = None
    else:
        detector = "suricata" if name.startswith("Suricata: ") else "wazuh"
        signature_id = str(alert["rule"]["id"])
        data = alert.get("data", {})
        message = alert.get("full_log") or compact(data)
        source = alert.get("location")
        source_mitre = alert["rule"].get("mitre")
        level = alert["rule"].get("level")
    timestamp = datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    event_id = hashlib.sha256(compact([scenario, detector, host, timestamp, signature_id, name, message]).encode()).hexdigest()
    raw_group = hashlib.sha256(compact([scenario, host, message]).encode()).hexdigest()
    labels = [] if annotation is None or annotation["event_label"] == "-" else [annotation["event_label"]]
    categories = sorted({LABEL_CATEGORIES[label] for label in labels})
    http = data.get("http", {})
    severity = "unknown" if level is None else (
        "informational" if level <= 3 else "low" if level <= 6 else
        "medium" if level <= 9 else "high" if level <= 12 else "critical")
    extra = {
        "scenario": scenario, "detector": detector, "agent_ip": agent_ip,
        "source_signature_id": signature_id, "source_rule_level": level,
        "source_mitre_annotations": [source_mitre] if source_mitre else [],
        "original_file": source_file, "original_line": source_line,
        "classification": classification, "classification_basis": basis,
        "classification_bases": [basis], "label_status": "attack_event_labeled" if labels else "unverified_background_candidate" if classification == "legitimate" else "unresolved",
        "event_labels": labels,
        "time_labels": [annotation["time_label"]] if annotation else [],
        "all_attack_categories": categories,
        "all_sources": [source] if source else [], "occurrence_count": 1,
        "raw_message_group_id": raw_group, "mitre_ground_truth_available": False,
    }
    if source_kind == "aminer":
        extra["aminer"] = {
            "analysis_component_type": component.get("AnalysisComponentType"),
            "training_mode": component.get("TrainingMode"),
            "log_resources": alert["LogData"].get("LogResources", []),
            "log_timestamps": alert["LogData"].get("Timestamps", []),
            "log_lines_count": alert["LogData"].get("LogLinesCount"),
        }
    url = first(http, "url") or first(data, "url")
    source_ip, source_port = endpoint(first(data, "src_ip", "srcip"), first(data, "src_port", "srcport"))
    destination_ip, destination_port = endpoint(first(data, "dest_ip", "dstip", "dst_ip"), first(data, "dest_port", "dstport", "dst_port"))
    return {
        "event_id": event_id, "timestamp": timestamp, "index": "ait_ads",
        "source": source, "sourcetype": detector, "host": host,
        "source_ip": source_ip, "destination_ip": destination_ip,
        "source_port": source_port, "destination_port": destination_port,
        "username": first(data, "srcuser", "dstuser", "user", "acct"),
        "http_method": first(http, "http_method") or first(data, "method"),
        "url": url, "uri_path": url.split("?", 1)[0] if url else None,
        "status_code": first(http, "status") or first(data, "status"),
        "command": first(data, "command", "cmdline"),
        "process": first(data, "exe", "process"), "parent_process": first(data, "parent_process"),
        "signature": name, "attack_category": categories[0] if categories else classification,
        "mitre_techniques": [], "tactics": [], "severity": severity,
        "event_message": message, "additional_fields": extra,
        "custom_processed_data": {"parent_techniques": [], "child_techniques": [], "review_required": True},
    }


def merge_events(existing, incoming):
    left, right = existing["additional_fields"], incoming["additional_fields"]
    conflict = left["classification"] != right["classification"]
    winner = max((left["classification"], right["classification"]), key=CLASS_RANK.get)
    for key in ("event_labels", "time_labels", "all_attack_categories", "all_sources", "classification_bases"):
        left[key] = sorted(set(left[key]) | set(right[key]))
    by_json = {compact(v): v for v in left["source_mitre_annotations"] + right["source_mitre_annotations"]}
    left["source_mitre_annotations"] = [by_json[k] for k in sorted(by_json)]
    left["occurrence_count"] += right["occurrence_count"]
    left["classification"] = winner
    left["classification_basis"] = "upstream_event_label" if winner == "malicious" else "unresolved_duplicate_member" if winner == "uncertain" else left["classification_basis"]
    left["label_status"] = "attack_event_labeled" if winner == "malicious" else "unresolved" if winner == "uncertain" else "unverified_background_candidate"
    left["duplicate_label_conflict"] = left.get("duplicate_label_conflict", False) or conflict
    existing["attack_category"] = left["all_attack_categories"][0] if left["all_attack_categories"] else winner
    return existing


class Stats:
    def __init__(self):
        self.count = self.occurrences = 0
        self.earliest = self.latest = None
        self.scenarios = collections.Counter()
        self.detectors = collections.Counter()
        self.labels = collections.Counter()
        self.time_labels = collections.Counter()
        self.field_availability = collections.Counter()
        self.source_mitre_count = 0
        self.label_conflicts = 0

    def add(self, row):
        self.count += 1
        extra = row["additional_fields"]
        self.occurrences += extra["occurrence_count"]
        self.earliest = min(self.earliest or row["timestamp"], row["timestamp"])
        self.latest = max(self.latest or row["timestamp"], row["timestamp"])
        self.scenarios[extra["scenario"]] += 1
        self.detectors[row["sourcetype"]] += 1
        self.labels.update(extra["event_labels"])
        self.time_labels.update(extra["time_labels"])
        self.source_mitre_count += bool(extra["source_mitre_annotations"])
        self.label_conflicts += extra.get("duplicate_label_conflict", False)
        self.field_availability.update(k for k, v in row.items() if v is not None and v != "" and v != [])

    def as_dict(self):
        return {
            "unique_event_count": self.count, "source_row_count": self.occurrences,
            "duplicates_removed": self.occurrences - self.count,
            "earliest_timestamp": self.earliest, "latest_timestamp": self.latest,
            "scenario_counts": dict(self.scenarios), "sourcetype_counts": dict(self.detectors),
            "event_label_counts": dict(self.labels), "time_label_counts": dict(self.time_labels),
            "events_with_detector_mitre_annotations": self.source_mitre_count,
            "duplicate_label_conflict_count": self.label_conflicts,
            "field_availability": dict(self.field_availability),
        }


class ChunkWriter:
    def __init__(self, root, limit=MAX_CHUNK_BYTES):
        self.root, self.limit = root, limit
        self.root.mkdir(parents=True)
        self.handles, self.entries, self.numbers = {}, [], collections.Counter()

    def add(self, row, serialized):
        month = row["timestamp"][:7]
        encoded = serialized.encode("utf-8")
        if len(encoded) + 5 > self.limit:
            raise ValueError(f"Single event exceeds JSON chunk ceiling: {row['event_id']}")
        active = self.handles.get(month)
        if active and active[1]["bytes"] + len(encoded) + 2 + 3 > self.limit:
            self.close_month(month)
            active = None
        if active is None:
            self.numbers[month] += 1
            name = f"{month}-part-{self.numbers[month]:03d}.json"
            handle = (self.root / name).open("wb")
            handle.write(b"[\n")
            entry = {"file": name, "month": month, "events": 0, "bytes": 2, "earliest_timestamp": row["timestamp"], "latest_timestamp": row["timestamp"]}
            self.handles[month] = active = (handle, entry)
        handle, entry = active
        prefix = b",\n" if entry["events"] else b""
        handle.write(prefix + encoded)
        entry["bytes"] += len(prefix) + len(encoded)
        entry["events"] += 1
        entry["earliest_timestamp"] = min(entry["earliest_timestamp"], row["timestamp"])
        entry["latest_timestamp"] = max(entry["latest_timestamp"], row["timestamp"])

    def close_month(self, month):
        handle, entry = self.handles.pop(month)
        handle.write(b"\n]\n")
        entry["bytes"] += 3
        handle.close()
        if entry["bytes"] > self.limit:
            raise ValueError(f"Chunk exceeds ceiling: {entry}")
        self.entries.append(entry)

    def close(self):
        for month in list(self.handles):
            self.close_month(month)
        self.entries.sort(key=lambda e: e["file"])
        write_json(self.root / "manifest.json", {"max_file_bytes": self.limit, "event_count": sum(e["events"] for e in self.entries), "files": self.entries})
        lines = ["# Monthly event chunks", "", "Each file is a complete JSON array capped at 40,000,000 UTF-8 bytes. Months use UTC event time. These are copies of `../events.jsonl`; do not combine both representations when counting events.", "", "| File | Events | Bytes |", "| --- | ---: | ---: |"]
        lines += [f"| [{e['file']}]({e['file']}) | {e['events']:,} | {e['bytes']:,} |" for e in self.entries]
        (self.root / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def describe(root, title, stats, note):
    write_json(root / "summary.json", stats.as_dict())
    lines = [f"# {title}", "", note, "", "`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.", "", "MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.", "", "| Statistic | Value |", "| --- | ---: |", f"| Unique alerts | {stats.count:,} |", f"| Original rows represented | {stats.occurrences:,} |", f"| Duplicate rows merged | {stats.occurrences - stats.count:,} |", f"| Earliest UTC event | {stats.earliest} |", f"| Latest UTC event | {stats.latest} |", "", "## Scenarios", "", "| Scenario | Unique alerts |", "| --- | ---: |"]
    lines += [f"| {k} | {v:,} |" for k, v in sorted(stats.scenarios.items())]
    lines += ["", "## Event labels", "", "| Upstream label | Unique alerts |", "| --- | ---: |"]
    lines += [f"| {k} | {v:,} |" for k, v in sorted(stats.labels.items())]
    (root / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build(data_root, output, scenarios=SCENARIOS, chunk_bytes=MAX_CHUNK_BYTES):
    data_root, output = data_root.resolve(), output.resolve()
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite existing results: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    annotations_root = data_root / "annotations"
    provenance = json.loads((annotations_root / "sources.json").read_text())
    for artifact in provenance["artifacts"]:
        rel = Path(artifact["path"]).relative_to("data/annotations")
        if digest_file(annotations_root / rel) != artifact["sha256"]:
            raise ValueError(f"Annotation source checksum mismatch: {rel}")
    stage = Path(tempfile.mkdtemp(prefix="." + output.name + "-building-", dir=output.parent))
    db_path = stage / ".build.sqlite3"
    db = sqlite3.connect(db_path)
    db.executescript("""
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        PRAGMA cache_size=-131072;
        CREATE TABLE events (id TEXT PRIMARY KEY, seq INTEGER, class TEXT, data TEXT);
        CREATE TABLE source_rows (seq INTEGER PRIMARY KEY, id TEXT, source_file TEXT, source_line INTEGER, annotation_index INTEGER, event_label TEXT, time_label TEXT);
    """)
    source_files = []
    raw_classes, raw_labels = collections.Counter(), collections.Counter()
    verified_rows = omitted_rows = sequence = 0
    with zipfile.ZipFile(annotations_root / "alerts_csv.zip") as archive:
        for scenario in scenarios:
            hosts = host_mapping(annotations_root / "server_configs" / f"{scenario}.yaml")
            with archive.open(f"alerts_csv/{scenario}_alerts.txt") as source_annotations:
                rows = csv.reader(io.TextIOWrapper(source_annotations, encoding="utf-8"))
                if next(rows) != ["time", "name", "ip", "host", "short", "time_label", "event_label"]:
                    raise ValueError("Unexpected source annotation header")
                annotation_index = 0
                for kind in ("wazuh", "aminer"):
                    source_file = f"{scenario}_{kind}.json"
                    path = data_root / source_file
                    count = 0
                    checksum = hashlib.sha256()
                    with path.open("rb") as source:
                        for count, raw in enumerate(source, 1):
                            checksum.update(raw)
                            alert = json.loads(raw)
                            projected = projection(alert, kind, hosts)
                            skipped = kind == "wazuh" and b"The average number" in raw
                            annotation = None
                            if not skipped:
                                annotation_index += 1
                                try:
                                    annotation = checked_annotation(next(rows), projected, f"{source_file}:{count}")
                                except StopIteration:
                                    raise ValueError(f"Annotation stream ended early at {source_file}:{count}") from None
                                verified_rows += 1
                            else:
                                omitted_rows += 1
                            classification, _ = classify(annotation)
                            raw_classes[classification] += 1
                            raw_labels[annotation["event_label"] if annotation else "omitted"] += 1
                            row = normalize(alert, kind, scenario, projected, annotation, source_file, count)
                            sequence += 1
                            packed = compact(row)
                            inserted = db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?)", (row["event_id"], sequence, classification, packed)).rowcount
                            if not inserted:
                                existing = json.loads(db.execute("SELECT data FROM events WHERE id=?", (row["event_id"],)).fetchone()[0])
                                row = merge_events(existing, row)
                                db.execute("UPDATE events SET class=?,data=? WHERE id=?", (row["additional_fields"]["classification"], compact(row), row["event_id"]))
                            db.execute("INSERT INTO source_rows VALUES (?,?,?,?,?,?,?)", (sequence, row["event_id"], source_file, count, annotation_index if annotation else None, annotation["event_label"] if annotation else None, annotation["time_label"] if annotation else None))
                            if sequence % 100_000 == 0:
                                db.commit()
                                print(f"Joined {sequence:,} source alerts", flush=True)
                    source_files.append({"path": source_file, "rows": count, "bytes": path.stat().st_size, "sha256": checksum.hexdigest()})
                    print(f"Verified {source_file}: {count:,} rows", flush=True)
                if next(rows, None) is not None:
                    raise ValueError(f"Unused source annotations for {scenario}")
    db.commit()
    db.execute("CREATE INDEX events_sequence ON events(seq)")
    partitions = {name: Stats() for name in CLASS_RANK}
    categories = {name: Stats() for name in sorted(set(LABEL_CATEGORIES.values()))}
    handles, category_handles, chunks = {}, {}, {}
    for name in partitions:
        root = stage / name
        root.mkdir()
        handles[name] = (root / "events.jsonl").open("w", encoding="utf-8")
        if name in {"legitimate", "uncertain"}:
            chunks[name] = ChunkWriter(root / "events-split", chunk_bytes)
    for name in categories:
        root = stage / "malicious" / name
        root.mkdir()
        category_handles[name] = (root / "events.jsonl").open("w", encoding="utf-8")
    for number, (classification, packed) in enumerate(db.execute("SELECT class,data FROM events ORDER BY seq"), 1):
        row = json.loads(packed)
        handles[classification].write(packed + "\n")
        partitions[classification].add(row)
        if classification in chunks:
            chunks[classification].add(row, packed)
        if classification == "malicious":
            for category in row["additional_fields"]["all_attack_categories"]:
                category_handles[category].write(packed + "\n")
                categories[category].add(row)
        if number % 250_000 == 0:
            print(f"Exported {number:,} unique alerts", flush=True)
    for handle in [*handles.values(), *category_handles.values()]:
        handle.close()
    for writer in chunks.values():
        writer.close()
    with (stage / "source_rows.jsonl").open("w", encoding="utf-8") as f:
        for event_id, source_file, source_line, annotation_index, label, time_label, classification in db.execute("SELECT s.id,s.source_file,s.source_line,s.annotation_index,s.event_label,s.time_label,e.class FROM source_rows s JOIN events e ON e.id=s.id ORDER BY s.seq"):
            f.write(compact({"source_file": source_file, "source_line": source_line, "annotation_index": annotation_index, "event_id": event_id, "classification": classification, "event_label": label, "time_label": time_label}) + "\n")
    unique = sum(s.count for s in partitions.values())
    represented = sum(s.occurrences for s in partitions.values())
    if represented != sequence or verified_rows + omitted_rows != sequence:
        raise ValueError("Source partition conservation failed")
    for name, stats in partitions.items():
        note = {
            "malicious": "Attack-related alerts matched to nonempty upstream event labels. Positive event labels take precedence over time windows, including the documented DNS exfiltration cases outside those windows.",
            "legitimate": "Background candidates with event_label='-' and time_label='false_positive'. These are not independently verified benign. Unmatched alerts inside attack windows are in ../uncertain/.",
            "uncertain": "Unmatched alerts inside attack windows, or alerts omitted by upstream analysis. These rows are excluded from the malicious and legitimate sets and require review.",
        }[name]
        describe(stage / name, name.title() + " alert export", stats, note)
    for name, stats in categories.items():
        labels = sorted(k for k, v in LABEL_CATEGORIES.items() if v == name)
        describe(stage / "malicious" / name, name.replace("_", " ").title(), stats, f"Matched upstream event labels: {', '.join(labels)}. Category assignment organizes the source attack labels; it does not add MITRE technique ground truth. Account switching is kept separate because changing user alone does not prove privilege escalation.")
    now = datetime.now(timezone.utc)
    summary = {
        "schema_version": 1, "source": "AIT Alert Data Set", "extraction_datetime": now.isoformat(),
        "extraction_datetime_local": now.astimezone(ZoneInfo("Australia/Melbourne")).isoformat(),
        "source_raw_event_count": sequence, "raw_source_event_count": sequence,
        "source_files": source_files, "unique_event_count": unique, "duplicates_removed": sequence - unique,
        "classification_counts": {k: s.count for k, s in partitions.items()},
        "raw_annotation_classification_counts": dict(raw_classes), "raw_event_label_counts": dict(raw_labels),
        "category_counts": {k: s.count for k, s in categories.items()},
        "category_memberships": sum(s.count for s in categories.values()),
        "annotation_join": {"verified_rows": verified_rows, "omitted_by_upstream_rows": omitted_rows, "projection_mismatches": 0, "unused_annotation_rows": 0, "method": "ordered source alignment, independently checking original timestamp second, full description, agent IP and configured host on every row"},
        "classification_note": CLASSIFICATION_NOTE, "mitre_gold_label_count": 0,
        "upstream_commit": provenance["upstream_commit"], "annotation_sources": provenance,
        "deduplication": {"identity": ["scenario", "detector", "host", "original_event_timestamp", "rule_or_component_id", "description", "event_message"], "source_locations_excluded": True, "conflict_precedence": ["malicious", "uncertain", "legitimate"], "source_row_index": "source_rows.jsonl"},
        "validation_passed": False,
        "paths": {"malicious": "malicious/", "legitimate": "legitimate/", "uncertain": "uncertain/", "classification_rules": "classification_rules.json", "provenance": "source_rows.jsonl"},
    }
    write_json(stage / "summary.json", summary)
    write_json(stage / "classification_rules.json", {"label_to_category": LABEL_CATEGORIES, "classification": CLASSIFICATION_NOTE, "precedence": ["attack_event_label", "unmatched_false_positive_time", "uncertain"], "mitre_techniques": "No gold labels; detector mappings retained only in additional_fields.source_mitre_annotations", "severity": "Source Wazuh level: <=3 informational, <=6 low, <=9 medium, <=12 high, otherwise critical; AMiner unknown", "max_json_chunk_bytes": chunk_bytes})
    write_json(stage / "malicious" / "annotation_report.json", {"mitre_gold_labels_available": False, "semantic_technique_annotations_added": 0, "review_required": True, "note": "Empty technique arrays do not assert no technique occurred. They mean no independent MITRE gold annotation is supplied. Original Wazuh annotations are detector metadata."})
    lines = ["# AIT classified alert exports", "", f"Generated {summary['extraction_datetime_local']} (Australia/Melbourne).", "", CLASSIFICATION_NOTE, "", "| Set | Unique alerts | Original rows represented |", "| --- | ---: | ---: |"]
    lines += [f"| [{name}/]({name}/README.md) | {stats.count:,} | {stats.occurrences:,} |" for name, stats in partitions.items()]
    lines += ["", f"All {sequence:,} original alerts are represented by {unique:,} unique alert identities; {sequence - unique:,} duplicate observations were merged. No original files were changed.", "", "## Files", "", "- `malicious/events.jsonl`: combined unique attack-related alerts; category subdirectories are membership copies.", "- `legitimate/events.jsonl`: background candidates; `events-split/` holds monthly JSON array copies, capped at 40 MB.", "- `uncertain/events.jsonl`: unresolved cases, also supplied as monthly JSON chunks.", "- `source_rows.jsonl`: every original file/line, exact annotation row, final event ID and partition. This is provenance, not another event export.", "- `summary.json`: counts, hashes, annotation alignment and deduplication policy.", "- `classification_rules.json`: complete category/classification policy.", "- `validation.json`: independent full-output validation (written by the validation command).", "", "## ADSIS and RAG evaluation", "", "`event_message` exposes the original log text using the same core schema as the Splunk v3 export. Technique/tactic and `custom_processed_data` technique arrays remain empty because this release has no independent MITRE ground truth. Empty arrays mean unannotated, not negative technique examples. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` from model inputs, prompts, retrieval queries, embeddings and indexed test documents: they contain labels or detector annotations. Preserve scenario and raw-message group IDs outside the model input when splitting evaluation sets. Keep entire scenarios or attack episodes together; detector-specific alerts can still describe the same underlying activity.", "", "The annotation join verifies each original event's integer-second timestamp, complete description, agent IP and configured host in the pinned authors' Wazuh-then-AMiner order. Descriptions and second-level timestamps are not unique keys; order is used only after these checks. No unmatched row is silently assigned a positive label.", "", "## Reproduce", "", "From the repository root:", "", "```bash", "python scripts/prepare_dataset.py --data-root data --output corpus_full", "python scripts/validate_results.py --data-root data --results corpus_full --output corpus_full/validation.json", "```", "", "Use a fresh output directory for each build. Preparation and validation are offline after the annotation sources have been downloaded. Original alert JSON objects can be recovered by file and 1-based line number; their SHA256 hashes are in the summary.", "", "## Sources", "", "- [Official AIT release and separate phase windows](https://zenodo.org/records/8263181)", f"- [Pinned authors' analysis and processed event labels]({provenance['upstream_commit_url']})", "- `data/annotations/sources.json` records artifact URLs and SHA256 hashes."]
    (stage / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    db.close()
    db_path.unlink()
    stage.rename(output)
    print(compact({"output": str(output), "raw_alerts": sequence, "unique_alerts": unique, "partitions": summary["classification_counts"]}), flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=Path("data"))
    parser.add_argument("--output", type=Path, default=Path("corpus_full"))
    args = parser.parse_args()
    build(args.data_root, args.output)


if __name__ == "__main__":
    main()
