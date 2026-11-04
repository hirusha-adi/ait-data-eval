#!/usr/bin/env python3
"""Independently validate a prepared AIT evaluation dataset using bounded memory.

Original inputs are read only. SQLite stores IDs and row provenance so validation
does not need to load millions of events into memory.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from typing import Any, Iterator
import zipfile


CLASSIFICATIONS = ("malicious", "legitimate", "uncertain")
MAX_CHUNK_BYTES = 40_000_000
CORE_FIELDS = {
    "event_id", "timestamp", "index", "source", "sourcetype", "host",
    "source_ip", "destination_ip", "source_port", "destination_port", "username",
    "http_method", "url", "uri_path", "status_code", "command", "process",
    "parent_process", "signature", "attack_category", "mitre_techniques", "tactics",
    "severity", "event_message", "additional_fields", "custom_processed_data",
}
CHUNK_NAME = re.compile(r"([0-9]{4}-[0-9]{2})-part-([0-9]+)\.json")
ATTACK_CATEGORIES = {
    "service_scan": "reconnaissance", "dns_scan": "reconnaissance",
    "wpscan": "reconnaissance", "dirb": "reconnaissance",
    "online_cracking": "brute_force", "crack_passwords": "brute_force",
    "escalated_sudo_command": "privilege_escalation",
    "attacker_change_user": "account_switching", "webshell_cmd": "web_attacks",
    "dnsteal": "data_exfiltration",
}


def canonical_digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class ResultsValidator:
    def __init__(self, results: Path, data_root: Path, database: Path,
                 max_chunk_bytes: int = MAX_CHUNK_BYTES):
        self.results = results.resolve()
        self.data_root = data_root.resolve()
        self.max_chunk_bytes = max_chunk_bytes
        self.errors: list[str] = []
        self.error_count = 0
        self.counts: Counter[str] = Counter()
        self.source_files: dict[str, dict[str, Any]] = {}
        self.source_cache: dict[str, Path | None] = {}
        self.has_annotations = False
        self.db = sqlite3.connect(database)
        self.db.executescript("""
            PRAGMA journal_mode=OFF;
            PRAGMA synchronous=OFF;
            PRAGMA cache_size=-32768;
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY,
                classification TEXT NOT NULL,
                digest TEXT NOT NULL,
                month TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                occurrence_count INTEGER,
                representative_source TEXT,
                representative_line INTEGER
            );
            CREATE INDEX events_partition ON events(classification, month, ordinal);
            CREATE TABLE expected_categories (
                category TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY(category, event_id)
            );
            CREATE TABLE actual_categories (
                category TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY(category, event_id)
            );
            CREATE TABLE source_rows (
                source_path TEXT NOT NULL,
                source_line INTEGER NOT NULL,
                event_id TEXT NOT NULL,
                label_grade INTEGER NOT NULL,
                annotation_scenario TEXT,
                annotation_index INTEGER,
                PRIMARY KEY(source_path, source_line),
                UNIQUE(annotation_scenario, annotation_index)
            );
            CREATE INDEX source_rows_event ON source_rows(event_id);
            CREATE TABLE provenance_categories (
                category TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY(category, event_id)
            );
            CREATE TABLE annotations (
                scenario TEXT NOT NULL,
                annotation_index INTEGER NOT NULL,
                event_label TEXT,
                time_label TEXT,
                PRIMARY KEY(scenario, annotation_index)
            );
        """)

    def error(self, message: str) -> None:
        self.error_count += 1
        if len(self.errors) < 100:
            self.errors.append(message)

    def load_json(self, path: Path) -> Any:
        try:
            with path.open(encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError) as exc:
            self.error(f"{path}: {exc}")
            return None

    def jsonl(self, path: Path) -> Iterator[tuple[int, dict[str, Any]]]:
        try:
            handle = path.open("rb")
        except OSError as exc:
            self.error(f"{path}: {exc}")
            return
        with handle:
            for line_number, line in enumerate(handle, 1):
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError("expected a JSON object")
                except ValueError as exc:
                    self.error(f"{path}:{line_number}: malformed row: {exc}")
                    continue
                yield line_number, row

    def resolve_source(self, name: str) -> Path | None:
        """Accept data-root-relative paths and repository-relative data/ paths."""
        if name in self.source_cache:
            return self.source_cache[name]
        path = Path(name)
        candidates = [path] if path.is_absolute() else [
            self.data_root / path, self.data_root.parent / path
        ]
        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved.is_relative_to(self.data_root) and resolved.is_file():
                self.source_cache[name] = resolved
                return resolved
        self.error(f"Source file does not resolve inside data root: {name!r}")
        self.source_cache[name] = None
        return None

    def check_sources(self, summary: dict[str, Any]) -> None:
        sources = summary.get("source_files")
        if not isinstance(sources, list) or not sources:
            self.error("summary.json: source_files must be a nonempty list")
            return
        for entry in sources:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                self.error("summary.json: malformed source_files entry")
                continue
            path = self.resolve_source(entry["path"])
            if path is None:
                continue
            key = str(path)
            if key in self.source_files:
                self.error(f"Duplicate source file in manifest: {entry['path']}")
                continue
            digest = hashlib.sha256()
            rows = 0
            with path.open("rb") as handle:
                for rows, line in enumerate(handle, 1):
                    digest.update(line)
                    try:
                        value = json.loads(line)
                        if not isinstance(value, dict):
                            raise ValueError("expected a JSON object")
                    except ValueError as exc:
                        self.error(f"{path}:{rows}: malformed source row: {exc}")
            if entry.get("rows") != rows:
                self.error(f"{path}: source row count {rows} differs from manifest {entry.get('rows')}")
            if entry.get("sha256") != digest.hexdigest():
                self.error(f"{path}: source SHA-256 differs from manifest")
            self.source_files[key] = {"rows": rows, "references": 0, "index": len(self.source_files)}
            self.counts["raw_source_event_count"] += rows
        declared_count = summary.get("source_raw_event_count", summary.get("raw_source_event_count"))
        if declared_count != self.counts["raw_source_event_count"]:
            self.error("summary.json: source_raw_event_count differs from source file rows")
        if "raw_source_event_count" in summary and summary["raw_source_event_count"] != self.counts["raw_source_event_count"]:
            self.error("summary.json: raw_source_event_count differs from source file rows")
        actual_sources = {str(path.resolve()) for suffix in ("*_wazuh.json", "*_aminer.json") for path in self.data_root.glob(suffix)}
        if actual_sources != set(self.source_files):
            self.error("summary.json: source_files does not list exactly all original Wazuh/AMiner JSON files")

    def check_no_promoted_mitre(self, row: dict[str, Any], location: str) -> None:
        for field in ("mitre_techniques", "tactics", "mitre_tactics"):
            if field in row and row[field]:
                self.error(f"{location}: {field} promotes detector metadata to ground truth")
        for field in ("mitre_techniques", "tactics"):
            if row.get(field) != []:
                self.error(f"{location}: {field} must be an empty list")
        processed = row.get("custom_processed_data")
        if processed is not None:
            def visit(value: Any) -> None:
                if isinstance(value, dict):
                    for key, item in value.items():
                        if ("technique" in key.lower() or "tactic" in key.lower()) and item:
                            self.error(f"{location}: custom_processed_data.{key} must be empty")
                        else:
                            visit(item)
                elif isinstance(value, list):
                    for item in value:
                        visit(item)
            visit(processed)

    def index_annotations(self) -> None:
        archive_path = self.data_root / "annotations" / "alerts_csv.zip"
        if not archive_path.is_file():
            return
        self.has_annotations = True
        try:
            source_scenarios = {Path(path).stem.rsplit("_", 1)[0] for path in self.source_files}
            with zipfile.ZipFile(archive_path) as archive:
                for member in archive.namelist():
                    if not member.endswith("_alerts.txt"):
                        continue
                    scenario = Path(member).stem.removesuffix("_alerts")
                    if scenario not in source_scenarios:
                        continue
                    with archive.open(member) as binary:
                        reader = csv.DictReader(io.TextIOWrapper(binary, encoding="utf-8"))
                        for index, row in enumerate(reader, 1):
                            self.db.execute("INSERT INTO annotations VALUES (?,?,?,?)", (
                                scenario, index, row.get("event_label"), row.get("time_label")
                            ))
                            self.counts["annotation_rows"] += 1
        except (OSError, ValueError, zipfile.BadZipFile, sqlite3.IntegrityError) as exc:
            self.error(f"{archive_path}: cannot index annotation source: {exc}")
        self.db.commit()

    @staticmethod
    def event_month(row: dict[str, Any]) -> str:
        for key in ("timestamp", "@timestamp", "_time", "time"):
            value = row.get(key)
            if isinstance(value, str) and len(value) >= 7:
                return value[:7]
        return "unknown"

    def check_partitions(self) -> None:
        for classification in CLASSIFICATIONS:
            folder = self.results / classification
            summary = self.load_json(folder / "summary.json")
            count = 0
            for line, row in self.jsonl(folder / "events.jsonl"):
                count += 1
                location = f"{folder / 'events.jsonl'}:{line}"
                if set(row) != CORE_FIELDS:
                    self.error(f"{location}: normalized schema differs: missing={sorted(CORE_FIELDS - set(row))}, extra={sorted(set(row) - CORE_FIELDS)}")
                for field in ("source_ip", "destination_ip"):
                    value = row.get(field)
                    if value is not None:
                        try:
                            if not isinstance(value, str):
                                raise ValueError("expected an IP address string or null")
                            ipaddress.ip_address(value)
                        except ValueError as exc:
                            self.error(f"{location}: invalid {field}: {exc}")
                for field in ("source_port", "destination_port"):
                    value = row.get(field)
                    if value is not None and (not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535):
                        self.error(f"{location}: {field} must be null or an integer from 0 to 65535")
                event_id = row.get("event_id")
                if not isinstance(event_id, str) or not event_id:
                    self.error(f"{location}: missing nonempty event_id")
                    continue
                self.check_no_promoted_mitre(row, location)
                additional_fields = row.get("additional_fields")
                if not isinstance(additional_fields, dict):
                    self.error(f"{location}: additional_fields must be an object")
                    additional_fields = {}
                if additional_fields.get("classification") != classification:
                    self.error(f"{location}: classification disagrees with partition")
                representative_file = additional_fields.get("original_file")
                representative_line = additional_fields.get("original_line")
                representative_source = None
                if isinstance(representative_file, str):
                    resolved = self.resolve_source(representative_file)
                    source_entry = self.source_files.get(str(resolved)) if resolved else None
                    if source_entry is not None:
                        representative_source = str(source_entry["index"])
                if representative_source is None or not isinstance(representative_line, int) or isinstance(representative_line, bool):
                    self.error(f"{location}: representative original_file/original_line does not resolve")
                    representative_line = None
                occurrence_count = additional_fields.get("occurrence_count") if isinstance(additional_fields, dict) else None
                if not isinstance(occurrence_count, int) or isinstance(occurrence_count, bool) or occurrence_count < 1:
                    self.error(f"{location}: additional_fields.occurrence_count must be a positive integer")
                    occurrence_count = None
                if classification == "malicious":
                    processed = row.get("custom_processed_data")
                    if not isinstance(processed, dict) or processed.get("review_required") is not True:
                        self.error(f"{location}: malicious custom_processed_data must require review")
                    elif processed.get("parent_techniques") != [] or processed.get("child_techniques") != []:
                        self.error(f"{location}: malicious custom_processed_data techniques must be empty lists")
                try:
                    self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)", (
                        event_id, classification, canonical_digest(row), self.event_month(row), count, occurrence_count,
                        representative_source, representative_line
                    ))
                except sqlite3.IntegrityError:
                    self.error(f"{location}: duplicate or overlapping event_id {event_id}")
                if classification == "malicious":
                    categories = additional_fields.get("all_attack_categories")
                    if not isinstance(categories, list) or not categories:
                        self.error(f"{location}: all_attack_categories must be a nonempty list")
                    else:
                        for category in categories:
                            if not isinstance(category, str) or not category:
                                self.error(f"{location}: invalid attack category")
                                continue
                            try:
                                self.db.execute("INSERT INTO expected_categories VALUES (?,?)", (category, event_id))
                            except sqlite3.IntegrityError:
                                self.error(f"{location}: repeated attack category {category}")
                elif additional_fields.get("all_attack_categories") != []:
                    self.error(f"{location}: nonmalicious partition must have empty all_attack_categories")
            self.counts[classification] = count
            if isinstance(summary, dict):
                declared = next((summary[k] for k in ("event_count", "count", "unique_event_count", "total_events") if k in summary), None)
                if declared != count:
                    self.error(f"{folder / 'summary.json'}: event count {declared} differs from {count}")
        self.db.commit()

    def check_categories(self) -> None:
        folder = self.results / "malicious"
        for path in sorted(folder.glob("**/events.jsonl")):
            if path.parent == folder:
                continue
            category = path.parent.name
            for line, row in self.jsonl(path):
                event_id = row.get("event_id")
                if not isinstance(event_id, str) or not event_id:
                    self.error(f"{path}:{line}: category row lacks event_id")
                    continue
                canonical = self.db.execute("SELECT classification,digest FROM events WHERE event_id=?", (event_id,)).fetchone()
                if canonical is None or canonical != ("malicious", canonical_digest(row)):
                    self.error(f"{path}:{line}: category row differs from canonical malicious event {event_id}")
                try:
                    self.db.execute("INSERT INTO actual_categories VALUES (?,?)", (category, event_id))
                except sqlite3.IntegrityError:
                    self.error(f"{path}:{line}: duplicate category member {event_id}")
        for name, query in (
            ("missing", "SELECT category,event_id FROM expected_categories EXCEPT SELECT category,event_id FROM actual_categories"),
            ("unexpected", "SELECT category,event_id FROM actual_categories EXCEPT SELECT category,event_id FROM expected_categories"),
        ):
            for category, event_id in self.db.execute(query):
                self.error(f"Category membership {name}: {category}/{event_id}")

    def check_chunks(self, classification: str, required: bool) -> None:
        folder = self.results / classification / "events-split"
        if not folder.is_dir():
            if required:
                self.error(f"Missing chunk directory: {folder}")
            return
        cursors: dict[str, Iterator[tuple[str, str]]] = {}
        paths = []
        for path in folder.glob("**/*.json"):
            if path.name == "manifest.json":
                continue
            if CHUNK_NAME.fullmatch(path.name) is None:
                self.error(f"{path}: unexpected JSON file in events-split")
                continue
            paths.append(path)
        paths.sort(key=lambda path: (CHUNK_NAME.fullmatch(path.name)[1], int(CHUNK_NAME.fullmatch(path.name)[2])))
        for path in paths:
            if path.stat().st_size > self.max_chunk_bytes:
                self.error(f"{path}: chunk exceeds {self.max_chunk_bytes} bytes")
                continue
            content = self.load_json(path)
            if not isinstance(content, list):
                self.error(f"{path}: chunk must be a JSON array")
                continue
            chunk_months: set[str] = set()
            for index, row in enumerate(content):
                if not isinstance(row, dict):
                    self.error(f"{path}[{index}]: chunk event must be an object")
                    continue
                month = self.event_month(row)
                chunk_months.add(month)
                if month not in cursors:
                    cursors[month] = iter(self.db.execute(
                        "SELECT event_id,digest FROM events WHERE classification=? AND month=? ORDER BY ordinal",
                        (classification, month),
                    ))
                expected = next(cursors[month], None)
                actual = (row.get("event_id"), canonical_digest(row))
                if expected != actual:
                    self.error(f"{path}[{index}]: chunk conservation/order mismatch for month {month}")
                self.counts[f"{classification}_chunk_events"] += 1
            if len(chunk_months) > 1:
                self.error(f"{path}: one chunk contains events from multiple months")
            elif chunk_months and next(iter(chunk_months)) != CHUNK_NAME.fullmatch(path.name)[1]:
                self.error(f"{path}: chunk month differs from filename")
        if self.counts[f"{classification}_chunk_events"] != self.counts[classification]:
            self.error(f"{classification}: chunks do not conserve all partition events")
        for month, cursor in cursors.items():
            if next(cursor, None) is not None:
                self.error(f"{classification}: missing chunk events for month {month}")

    def check_provenance(self) -> None:
        path = self.results / "source_rows.jsonl"
        for line, row in self.jsonl(path):
            self.counts["source_rows"] += 1
            name = row.get("source_file", row.get("path"))
            source_line = row.get("source_line", row.get("line"))
            event_id = row.get("event_id")
            if not isinstance(event_id, str) or not event_id:
                self.error(f"{path}:{line}: source row lacks event_id")
                continue
            annotation_index = row.get("annotation_index")
            if "annotation_index" not in row or (annotation_index is not None and (
                not isinstance(annotation_index, int) or isinstance(annotation_index, bool) or annotation_index < 1
            )):
                self.error(f"{path}:{line}: annotation_index must be null or a positive integer")
                annotation_index = None
            if "event_label" not in row or "time_label" not in row:
                self.error(f"{path}:{line}: missing original event_label/time_label")
            if not isinstance(name, str) or not isinstance(source_line, int) or isinstance(source_line, bool):
                self.error(f"{path}:{line}: malformed source file/line reference")
                continue
            resolved = self.resolve_source(name)
            if resolved is None:
                continue
            source = self.source_files.get(str(resolved))
            if source is None or not 1 <= source_line <= source["rows"]:
                self.error(f"{path}:{line}: source row is outside manifest bounds")
                continue
            scenario = resolved.stem.rsplit("_", 1)[0]
            if self.has_annotations and isinstance(annotation_index, int):
                annotation = self.db.execute(
                    "SELECT event_label,time_label FROM annotations WHERE scenario=? AND annotation_index=?",
                    (scenario, annotation_index),
                ).fetchone()
                if annotation != (row.get("event_label"), row.get("time_label")):
                    self.error(f"{path}:{line}: annotation reference/labels do not match official archive")
                self.counts["annotation_references"] += 1
            canonical = self.db.execute("SELECT classification FROM events WHERE event_id=?", (event_id,)).fetchone()
            if canonical is None or row.get("classification") != canonical[0]:
                self.error(f"{path}:{line}: event/classification does not resolve to a partition")
            label = row.get("event_label")
            if annotation_index is not None and isinstance(label, str) and label not in ("", "-"):
                grade = 2
                category = ATTACK_CATEGORIES.get(label)
                if category is None:
                    self.error(f"{path}:{line}: unmapped positive event label {label!r}")
                else:
                    self.db.execute("INSERT OR IGNORE INTO provenance_categories VALUES (?,?)", (category, event_id))
            elif annotation_index is not None and label == "-" and row.get("time_label") == "false_positive":
                grade = 0
            else:
                grade = 1
            try:
                self.db.execute("INSERT INTO source_rows VALUES (?,?,?,?,?,?)", (
                    source["index"], source_line, event_id, grade,
                    scenario if annotation_index is not None else None, annotation_index
                ))
                source["references"] += 1
            except sqlite3.IntegrityError:
                self.error(f"{path}:{line}: duplicate raw source row or annotation reference")
        for name, source in self.source_files.items():
            if source["references"] != source["rows"]:
                self.error(f"{name}: provenance does not conserve source rows")
        for (event_id,) in self.db.execute("SELECT event_id FROM events WHERE NOT EXISTS (SELECT 1 FROM source_rows WHERE source_rows.event_id=events.event_id)"):
            self.error(f"Normalized event lacks source provenance: {event_id}")
        for (event_id,) in self.db.execute("""
            SELECT event_id FROM events WHERE NOT EXISTS (
                SELECT 1 FROM source_rows WHERE source_rows.event_id=events.event_id
                AND source_rows.source_path=events.representative_source
                AND source_rows.source_line=events.representative_line
            )
        """):
            self.error(f"Normalized event representative reference does not map to its event_id: {event_id}")
        for event_id, declared, actual in self.db.execute("""
            SELECT events.event_id, events.occurrence_count, COUNT(source_rows.event_id)
            FROM events LEFT JOIN source_rows ON source_rows.event_id=events.event_id
            GROUP BY events.event_id HAVING events.occurrence_count != COUNT(source_rows.event_id)
        """):
            self.error(f"{event_id}: occurrence_count {declared} differs from provenance count {actual}")
        for event_id, classification, grade in self.db.execute("""
            SELECT events.event_id, events.classification, MAX(source_rows.label_grade)
            FROM events JOIN source_rows ON source_rows.event_id=events.event_id
            GROUP BY events.event_id
        """):
            expected_classification = ("legitimate", "uncertain", "malicious")[grade]
            if classification != expected_classification:
                self.error(f"{event_id}: classification {classification} differs from merged original labels {expected_classification}")
        for name, query in (
            ("missing", "SELECT category,event_id FROM provenance_categories EXCEPT SELECT category,event_id FROM expected_categories"),
            ("unsupported", "SELECT category,event_id FROM expected_categories EXCEPT SELECT category,event_id FROM provenance_categories"),
        ):
            for category, event_id in self.db.execute(query):
                self.error(f"Provenance attack category {name}: {category}/{event_id}")
        if self.counts["source_rows"] != self.counts["raw_source_event_count"]:
            self.error("source_rows.jsonl count differs from raw source count")
        if self.has_annotations and self.counts["annotation_references"] != self.counts["annotation_rows"]:
            self.error("source_rows.jsonl does not conserve annotation archive references")
        self.db.commit()

    def run(self) -> dict[str, Any]:
        summary = self.load_json(self.results / "summary.json")
        if not isinstance(summary, dict):
            summary = {}
        self.check_sources(summary)
        self.index_annotations()
        self.check_partitions()
        self.check_categories()
        self.check_chunks("legitimate", required=True)
        self.check_chunks("uncertain", required=False)
        self.check_provenance()
        unique = self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        if summary.get("unique_event_count") != unique:
            self.error("summary.json: unique_event_count differs from partition IDs")
        if summary.get("duplicates_removed") != self.counts["raw_source_event_count"] - unique:
            self.error("summary.json: duplicates_removed does not conserve raw input rows")
        expected_counts = {key: self.counts[key] for key in CLASSIFICATIONS}
        if summary.get("classification_counts") != expected_counts:
            self.error("summary.json: classification_counts differs from partition rows")
        report = {
            "valid": self.error_count == 0,
            "error_count": self.error_count,
            "errors": self.errors,
            "counts": dict(self.counts, unique_event_count=unique),
            "max_chunk_bytes": self.max_chunk_bytes,
            "annotation_archive_checked": self.has_annotations,
        }
        self.db.close()
        return report


def validate_results(results: Path | str, data_root: Path | str,
                     max_chunk_bytes: int = MAX_CHUNK_BYTES) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="ait-validation-") as temporary:
        validator = ResultsValidator(Path(results), Path(data_root), Path(temporary) / "validation.sqlite3", max_chunk_bytes)
        return validator.run()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=Path("corpus_full"))
    parser.add_argument("--data-root", type=Path, default=Path("data"))
    parser.add_argument("--output", type=Path, help="Write the validation report as JSON")
    args = parser.parse_args()
    report = validate_results(args.results, args.data_root)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        summary_path = args.results / "summary.json"
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            summary = None
        if isinstance(summary, dict):
            summary["validation_passed"] = report["valid"]
            report_path = args.output.resolve()
            results_path = args.results.resolve()
            summary["validation_report"] = str(
                report_path.relative_to(results_path)
                if report_path.is_relative_to(results_path) else report_path
            )
            temporary_summary = summary_path.with_name(".summary-validation.tmp")
            temporary_summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            temporary_summary.replace(summary_path)
    print(json.dumps(report, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
