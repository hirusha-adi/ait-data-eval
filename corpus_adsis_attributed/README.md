# AIT events with model MITRE suggestions

`events.json` is the attributed ADSIS input. Original fields and IDs are preserved.
`events.clean.json` is the unchanged original input for independent mapping tests.
Category files are alternate views, not additional records. HTTP batch uploads
must contain at most 50 records each.

`annotations.jsonl` contains model proposals, review decisions, exact evidence,
request metadata, errors and timing. `source/` contains unchanged held-out labels
and source metadata. Never submit these sidecars to ADSIS or its retriever.
`manifest.json` binds source, script, catalog and model configuration; `summary.json`
records counts and run completion. `results/` holds resumable per-record receipts.

These labels are unverified model suggestions, NOT independent ground truth.
Definition review and exact-quote checks reduce unsupported labels but do not
prove accuracy. Abstentions are unannotated, not negative examples. Failures and
not-run records remain explicit. More labels are not necessarily better labels.

ADSIS treats nonempty `mitre_techniques` as source mappings and skips its mapper.
Use the attributed file to exercise pre-annotated ingestion, not to measure RAG
accuracy. Empty annotations preserve the normal ADSIS mapper path. Human review
is required before using any generated label as a reference answer.
