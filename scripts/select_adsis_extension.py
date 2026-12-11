"""Select additional alerts for the 500-record ADSIS corpus from the disjoint full views."""

import argparse
import heapq
import json
from collections import defaultdict
from pathlib import Path

from sample_adsis import interleave, message_group

QUOTAS = {"aminer": 92, "suricata": 93, "wazuh": 93}
PARTITIONS = ("legitimate", "uncertain", "malicious")


def select(full, base):
    inherited = [json.loads(line) for line in (base / "source/labels.jsonl").open()]
    exclude_ids = {r["event_id"] for r in inherited}
    exclude_groups = {message_group(r) for r in inherited}
    strata = defaultdict(list)
    for partition in PARTITIONS:
        with (full / partition / "events.jsonl").open("rb") as source:
            for line in source:
                row = json.loads(line)
                meta = row["additional_fields"]
                detector = meta["detector"]
                eid = row["event_id"]
                if detector not in QUOTAS or eid in exclude_ids or message_group(row) in exclude_groups:
                    continue
                group = row["attack_category"] if partition == "malicious" else partition
                key = (detector, group, meta["scenario"], tuple(sorted(meta["event_labels"])), row["signature"] or "")
                # The lowest SHA-256 event IDs provide a stable order within each stratum.
                heap = strata[key]
                rank = -int(eid, 16)
                if len(heap) < 16:
                    heapq.heappush(heap, (rank, line))
                elif rank > heap[0][0]:
                    heapq.heapreplace(heap, (rank, line))

    chosen = {}
    seen_groups = set(exclude_groups)
    for detector, quota in QUOTAS.items():
        by_category = defaultdict(lambda: defaultdict(list))
        for (tool, group, scenario, labels, signature), heap in sorted(strata.items()):
            if tool == detector:
                by_category[group][scenario].append([line for _, line in sorted(heap, reverse=True)])
        categories = []
        for scenarios in by_category.values():
            categories.append(interleave([interleave(signatures) for signatures in scenarios.values()]))
        selected = []
        for line in interleave(categories):
            row = json.loads(line)
            group = message_group(row)
            if group in seen_groups:
                continue
            seen_groups.add(group)
            selected.append(row)
            if len(selected) == quota:
                break
        if len(selected) != quota:
            raise ValueError(f"Found {len(selected)} of {quota} requested {detector} alerts")
        chosen[detector] = selected
    return chosen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Directory for one source JSONL per detector")
    parser.add_argument("--full", type=Path, default=Path("corpus_full"))
    parser.add_argument("--base", type=Path, default=Path("corpus_adsis_attributed"))
    args = parser.parse_args()
    selected = select(args.full, args.base)
    args.output.mkdir(exist_ok=True, parents=True)
    for detector, rows in selected.items():
        with (args.output / f"{detector}.jsonl").open("w") as dest:
            for row in rows:
                dest.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
        print(detector, len(rows))


if __name__ == "__main__":
    main()
