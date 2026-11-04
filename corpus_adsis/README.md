# ADSIS test samples

This sample contains **222 unique records**, targeting **30 per category**. The source is the independently validated `corpus_full/` corpus. Selection is deterministic with seed `ait-adsis-30-v1`.

## Uploadable inputs

- `events.json`: every selected record in one valid JSON array.
- `malicious/events.json`: all selected malicious records.
- `malicious/<category>/events.json`: one array per malicious category.
- `legitimate/events.json`: background candidates.
- `uncertain/events.json`: review-only cases; no binary gold classification.

These files are alternate views of the same selection; use either the combined file or the group files to avoid testing records twice. The per-category files contain at most the requested record count and fit the ADSIS API batch limit of 50 when the default 30 is used. The combined file exceeds that API limit; use the per-category files or split it into batches of at most 50. The UI can select records from a combined array.

Inputs preserve original event evidence and use `alert_id=event_id` for stable output joins. Classification, technique/tactic arrays, `additional_fields`, and `custom_processed_data` are removed through a field allowlist.

## Held-out reference labels

`labels.jsonl` contains the original selected normalized records, including classification labels, source-file/line provenance and detector annotations, keyed by `event_id`. **Do not upload this file to ADSIS or include it in prompts, queries, embeddings or retrieval indexes.** Empty MITRE arrays mean unannotated. This sample does not add independent MITRE technique ground truth.

## Counts

| Group | Available | Requested | Selected | Shortfall |
| --- | ---: | ---: | ---: | ---: |
| `malicious/account_switching` | 100 | 30 | 30 | 0 |
| `malicious/brute_force` | 17 | 30 | 17 | 13 |
| `malicious/data_exfiltration` | 72,934 | 30 | 30 | 0 |
| `malicious/privilege_escalation` | 183 | 30 | 30 | 0 |
| `malicious/reconnaissance` | 1,743,977 | 30 | 30 | 0 |
| `malicious/web_attacks` | 25 | 30 | 25 | 5 |
| `legitimate` | 636,035 | 30 | 30 | 0 |
| `uncertain` | 14,557 | 30 | 30 | 0 |

Smaller categories include every available record; records are never fabricated or repeated to reach a quota. Distinct raw-message groups are preferred when enough are available. Scenario, detector, native-label and signature coverage is recorded in `summary.json` alongside source/output hashes and selected IDs.

## Reproduce

From the repository root, using a fresh output directory:

```bash
python scripts/sample_adsis.py --source corpus_full --output corpus_adsis --per-category 30 --seed ait-adsis-30-v1
```

The command refuses to overwrite an existing sample directory and makes no model or network calls.

## Validation

[Independent checks](validation.json) matched all 222 selected records to the full
corpus, their source-file references and official annotations. All inputs passed
offline ADSIS parsing and deterministic normalization with stable IDs and no
source MITRE mapping. All 38 offline tests pass; no model inference was run.

The selection covers all eight scenarios and three detectors, with 221 distinct
raw-message groups. Nine of the ten native attack labels are represented;
`dns_scan` is absent from the reconnaissance sample. These are functional test
examples, with coverage details in `summary.json` and `validation.json`.
