# AIT alert dataset evaluation

This repository organizes the AIT Alert Data Set for ADSIS evaluation using the
core event schema and report layout of the Splunk BOTS v3 classified export.

Prepared data is directly under [`corpus_full/`](corpus_full/README.md):

- `malicious/`: alerts matched to the authors' attack event labels, grouped into
  reconnaissance, brute force, privilege escalation, account switching, web
  attacks, and data exfiltration.
- `legitimate/`: background candidates with no attack event label and an upstream
  `false_positive` time label. These are not independently proven benign.
- `uncertain/`: unmatched alerts inside attack windows and any alerts omitted by
  the upstream analysis. Keep these out of binary gold evaluation until reviewed.

Each partition has a combined `events.jsonl`, a README and a summary. The
legitimate and uncertain sets also have monthly, valid JSON array chunks capped
at **40,000,000 bytes**. Category files are copies of malicious memberships; chunks
are copies of their partition. Do not count those copies as additional events.

The source dataset contains 2,655,821 JSON Lines records in 16 `.json` files across
eight scenarios. Original data remains unchanged. Every original row is indexed
in `corpus_full/source_rows.jsonl`; deduplicated alerts retain a representative
file/line and the number of original observations.

## ADSIS test sample

[`corpus_adsis/`](corpus_adsis/README.md) contains a deterministic sample for
functional testing. Upload `corpus_adsis/events.json` or an individual group's
`events.json`. These valid JSON arrays preserve the original alert evidence and
include stable `alert_id` values. Classification and source MITRE annotations are
kept separately in `corpus_adsis/labels.jsonl`; do not submit that file to ADSIS.

The sample contains 30 records from each category where available. Brute force
has only 17 records and web attacks have 25, so both are included in full. There
are 162 malicious examples, 30 legitimate/background candidates and 30 uncertain
examples: **222 unique records**. Uncertain examples are for review and abstention
testing; they do not have a verified binary label. This sample has no independent
MITRE technique ground truth.

## Labels and evaluation limits

Classification uses the authors' precomputed **event labels**, aligned against
every raw alert's original timestamp, description, agent IP and configured host
in the source order. Positive event labels take precedence over time windows.
Same-second projected fields are not treated as unique join keys.

This dataset has no independent MITRE technique ground truth. Normalized
`mitre_techniques`, `tactics`, and `custom_processed_data` technique arrays are
empty; this means **unannotated**, not that no technique occurred. Original Wazuh
MITRE rule mappings remain under
`additional_fields.source_mitre_annotations` as detector metadata.

`event_message` provides the original log text in an ADSIS-recognized field. Remove
`attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and
`custom_processed_data` from model inputs: these fields contain labels or detector
annotations.
Keep them outside prompts, retrieval queries, embeddings and indexed test documents.
Construct a reviewed technique-labeled subset for MITRE accuracy claims, and hold
out entire scenarios or attack episodes when comparing systems.

## Reproduce

Python 3.10 or later is required; preparation and validation use the standard
library. Put the original 16 JSON files from `ait_ads.zip` in `data/`. Pinned source
URLs and SHA256 hashes are in
[`data/annotations/sources.json`](data/annotations/sources.json).

```bash
python scripts/fetch_annotations.py
python scripts/prepare_dataset.py --data-root data --output corpus_full
python scripts/validate_results.py --data-root data --results corpus_full --output corpus_full/validation.json
python scripts/sample_adsis.py --source corpus_full --output corpus_adsis --per-category 30 --seed ait-adsis-30-v1
python -m unittest discover -s tests -v
```

Use a fresh output directory. Preparation checks annotation checksums, refuses to
overwrite existing results, verifies all source annotation joins and records raw
file checksums. Independent validation checks source conservation, partition
disjointness, provenance, original annotation references, category memberships,
and the JSON chunks. Check `validation.json` for the actual validation outcome.

Original data and full-corpus event payloads are excluded from Git. The small
`corpus_adsis/` sample, labels, summaries, documentation and scripts are committed.

## Sources

- [Official AIT Alert Data Set and separate attack windows](https://zenodo.org/records/8263181)
- [Authors' pinned event labels and analysis](https://github.com/ait-aecid/alert-data-set/tree/ce927ddaeaa674f6909e1de676fa7dc293e393bd)
