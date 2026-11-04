# AIT classified alert exports

Generated 2026-11-05T01:52:49.707883+11:00 (Australia/Melbourne).

Malicious means matched to an upstream attack event label. Legitimate means no upstream attack event label and a false_positive time label: background candidates, not independently proven benign. Unmatched alerts inside attack windows and alerts omitted by upstream remain uncertain. No MITRE gold labels are supplied; Wazuh mappings are detector annotations kept in additional_fields.

| Set | Unique alerts | Original rows represented |
| --- | ---: | ---: |
| [legitimate/](legitimate/README.md) | 636,035 | 819,028 |
| [uncertain/](uncertain/README.md) | 14,557 | 19,543 |
| [malicious/](malicious/README.md) | 1,817,236 | 1,817,250 |

All 2,655,821 original alerts are represented by 2,467,828 unique alert identities; 187,993 duplicate observations were merged. No original files were changed.

## Files

- `malicious/events.jsonl`: combined unique attack-related alerts; category subdirectories are membership copies.
- `legitimate/events.jsonl`: background candidates; `events-split/` holds monthly JSON array copies, capped at 40 MB.
- `uncertain/events.jsonl`: unresolved cases, also supplied as monthly JSON chunks.
- `source_rows.jsonl`: every original file/line, exact annotation row, final event ID and partition. This is provenance, not another event export.
- `summary.json`: counts, hashes, annotation alignment and deduplication policy.
- `classification_rules.json`: complete category/classification policy.
- `validation.json`: independent full-output validation (written by the validation command).

## ADSIS and RAG evaluation

`event_message` exposes the original log text using the same core schema as the Splunk v3 export. Technique/tactic and `custom_processed_data` technique arrays remain empty because this release has no independent MITRE ground truth. Empty arrays mean unannotated, not negative technique examples. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` from model inputs, prompts, retrieval queries, embeddings and indexed test documents: they contain labels or detector annotations. Preserve scenario and raw-message group IDs outside the model input when splitting evaluation sets. Keep entire scenarios or attack episodes together; detector-specific alerts can still describe the same underlying activity.

The annotation join verifies each original event's integer-second timestamp, complete description, agent IP and configured host in the pinned authors' Wazuh-then-AMiner order. Descriptions and second-level timestamps are not unique keys; order is used only after these checks. No unmatched row is silently assigned a positive label.

## Reproduce

From the repository root:

```bash
python scripts/prepare_dataset.py --data-root data --output corpus_full
python scripts/validate_results.py --data-root data --results corpus_full --output corpus_full/validation.json
```

Use a fresh output directory for each build. Preparation and validation are offline after the annotation sources have been downloaded. Original alert JSON objects can be recovered by file and 1-based line number; their SHA256 hashes are in the summary.

## Sources

- [Official AIT release and separate phase windows](https://zenodo.org/records/8263181)
- [Pinned authors' analysis and processed event labels](https://github.com/ait-aecid/alert-data-set/commit/ce927ddaeaa674f6909e1de676fa7dc293e393bd)
- Repository file `data/annotations/sources.json` records artifact URLs and SHA256 hashes.

## Verified result

[Independent validation](validation.json) passed with zero errors. All 2,655,821
original rows and official annotation references are accounted for. The three
partitions contain 2,467,828 disjoint alert identities, with 187,993 duplicate
observations merged. Category copies and all 34 monthly JSON chunks conserve their
parent exports; every chunk is below 40,000,000 bytes.

Full-corpus preparation was verified with 30 offline tests. These checks verify dataset organization and integrity;
no ADSIS model inference or RAG accuracy benchmark was run. Reproduction script
hashes and the validation timestamp are recorded in `summary.json`.
