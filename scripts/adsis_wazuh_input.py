"""Prepare a lossless, one-alert-per-ID input for ADSIS's single-record Linux audit parser."""

import argparse
import json
from pathlib import Path
import re


AUDIT_HEADER = re.compile(r"(?<!\S)type=(?:[A-Z0-9_]+) msg=audit\(([^)]+)\):")


def prepare_record(row):
    message = row["event_message"] or ""
    if row["sourcetype"] != "wazuh" or not AUDIT_HEADER.match(message):
        return row
    headers = list(AUDIT_HEADER.finditer(message))
    if len(headers) < 2:
        return row
    if len({m.group(1) for m in headers}) != 1:
        raise ValueError(f"Multiple audit serials in Wazuh alert {row['alert_id']}")
    starts = [m.start() for m in headers]
    records = [message[start:end].rstrip() for start, end in zip(starts, [*starts[1:], len(message)])]
    return dict(row, event_message=records[0], wazuh_audit_records=records, wazuh_full_log=message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Canonical clean or attributed events JSON array")
    parser.add_argument("output", type=Path, help="New ADSIS input JSON file")
    args = parser.parse_args()
    rows = [prepare_record(row) for row in json.loads(args.input.read_bytes())]
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(rows, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
