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

## Optional model MITRE annotations

[`scripts/sample_adsis_attribute.py`](scripts/sample_adsis_attribute.py) creates a
separate `corpus_adsis_attributed/` export using OpenRouter. It reads the222 clean
events once, proposes techniques, then checks supported candidates against active
ATT&CK definitions in a separate model review. Both passes require exact evidence
quotes. Unsupported cases can remain unannotated; there is no target label count

```bash
# Offline input/catalog check, no key or requests needed
python3 scripts/sample_adsis_attribute.py --dry-run

# OPENROUTER_API_KEY may also be set privately in the environment
python3 scripts/sample_adsis_attribute.py --env-file ../ADSIS/.env

# Resume pending events only, with the same source, script, catalog and settings
python3 scripts/sample_adsis_attribute.py --env-file ../ADSIS/.env --resume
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

The attributed `events.json` preserves all source fields and IDs, adding
`mitre_techniques` and model provenance. `events.clean.json` retains the original
clean inputs. `annotations.jsonl` stores accepted/rejected suggestions, evidence,
errors, latency and request metadata. Original labels stay unchanged under
`source/`; category arrays remain alternate views of the same events. Neither
reference labels nor category paths enter model prompts

**These are unverified model suggestions, not ground truth or measured accuracy.**
Human review is still needed. ADSIS skips its mapper when `mitre_techniques` is
nonempty, so the attributed file is for testing pre-annotated ingestion. Use the
clean copy when evaluating ADSIS mapping. An abstention is not a negative label.
Keep the sidecars out of ADSIS inputs, and limit HTTP batch requests to50 records

The 8 November 2026 export processed all222 events with57 model suggestions,
165 abstentions and no failures. It made288 OpenRouter requests using GPT-4.1.
The original corpus and clean copy passed byte/hash checks. All222 saved results
replayed,69 evidence quotes matched source text, and666 ADSIS source-mapping
checks passed. The offline repository suite passed56 tests. These checks cover
artifact integrity and input handling, not semantic label accuracy or a full
ADSIS analysis run. See the generated `summary.json` and `verification.json`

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
