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

## Reviewed MITRE ATT&CK annotations

The attributed export groups the same 222 alerts into **174 malicious,
48 legitimate and 0 unresolved**. Of the original 30 uncertain
alerts, 10 belonged to attacks and 20 to background activity. Two of the original
30 background candidates carried DNS exfiltration traffic. Each event's
`classification_review` records its source class, reviewed class and reason.
[Reviewed alerts](corpus_adsis_attributed/events.json) · [Classification counts and examples](corpus_adsis_attributed/README.md)

The malicious alerts each carry two to twelve Enterprise ATT&CK IDs.
`mitre_attributions` gives the name, reason and exact log excerpts for every ID.
A child also has a `parent_id`. All 222 alerts include at least one parent.
The 11 December 2026 review used Codex (`gpt-6`). The original OpenRouter
proposals used `openai/gpt-4.1`. [Malicious alerts](corpus_adsis_attributed/malicious/events.json)

All 17 brute-force alerts have **T1110** and **T1110.002**. Each links to a
web-shell request in the same scenario that identifies the hash-cracking
operation. The CPU sample or HTTP anomaly gets its child attribution from that
context. The DNS example shows a different case where the file name, fragment
number and equal-length data labels are visible in the alert itself.
[Brute-force alerts](corpus_adsis_attributed/malicious/brute_force/events.json) · [Hash-cracking request](corpus_adsis_attributed/results/0140.json) · [DNS evidence](corpus_adsis_attributed/results/0066.json)

The extended corpus contains **500 unique alerts**. It preserves these 222 reviews and adds 278 individually reviewed alerts across AMiner, Wazuh and Suricata. [Extended corpus](corpus_adsis_extended_attributed/README.md) · [Technique frequencies and per-alert index](corpus_adsis_extended_attributed/stats.md)

### Reproduce the export

The original OpenRouter run proposed techniques from the clean event alone and
checked candidates against ATT&CK definitions. Its receipts retain the original
provider outputs. The offline rebuild validates the saved evidence reviews and
recreates the combined file, category views, annotations, summary and verification report.

```bash
# Offline input/catalog check, no key or requests needed
python3 scripts/sample_adsis_attribute.py --dry-run

# Replay the 222 reviewed receipts locally
python3 scripts/sample_adsis_attribute.py --rebuild-reviewed

# A separate model-only run, if needed
python3 scripts/sample_adsis_attribute.py --output /tmp/ait-model-run --env-file ../ADSIS/.env

# Resume pending events only, with the same source, script, catalog and settings
python3 scripts/sample_adsis_attribute.py --output /tmp/ait-model-run --env-file ../ADSIS/.env --resume
```

Defaults are `openai/gpt-4.1`, temperature0, two workers,25 requests per minute,
1600 output tokens per request,90 seconds per request and at most two HTTP
attempts. Use `--model`, `--rpm`, `--workers`, `--timeout`, `--attempts` and
`--max-tokens` to change those bounds. `--stop-after 4` saves a partial run for
review before continuing with `--resume`. Retries are limited to transport errors
and transient HTTP statuses; failed completed records remain preserved. Auth or
credit errors stop new requests. Use a fresh directory to retry failed cases

The catalog defaults to `../ADSIS/rag_data/mitre_enterprise_raw.json`; use
`--catalog` for another local Enterprise ATT&CK STIX bundle. Catalog, source,
script and prompt hashes are recorded. The script uses Python's standard library
on Linux/macOS. Its [OpenRouter structured output contract](https://openrouter.ai/docs/guides/features/structured-outputs)
requires a compatible model/provider. No key is embedded in the script, manifests
or logs. Only the requested key is read from `--env-file`

ADSIS skips its mapper when an event has a nonempty `mitre_techniques` array.
Use `events.clean.json` when testing the mapper, keep the evidence and reference
files outside its inputs, and limit HTTP batches to 50 records. The reviewed
mappings are project annotations. AIT supplies attack-event labels and scenario
documentation but no independent per-alert MITRE answer key.

## Labels and evaluation limits

Classification uses the authors' precomputed **event labels**, aligned against
every raw alert's original timestamp, description, agent IP and configured host
in the source order. Positive event labels take precedence over time windows.
Same-second projected fields are not treated as unique join keys.

The full source corpus has no independent MITRE technique ground truth. Its normalized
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
