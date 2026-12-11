# Extended ADSIS attributed corpus

This corpus contains 500 distinct AIT detector alerts, with 350 classified as malicious and 150 as legitimate. Records 0001–0222 preserve the original attributed sample in its original order. Records 0223–0500 add 278 individually reviewed alerts. Every assigned parent technique and sub-technique has its own reason and quoted evidence. The class and attack-category files reuse the canonical alert IDs. [Statistics and 500-alert index](stats.md)

| Detector | Original alerts | Added alerts | Extended corpus |
| --- | ---: | ---: | ---: |
| AMiner | 116 | 92 | 208 |
| Wazuh | 56 | 93 | 149 |
| Suricata | 50 | 93 | 143 |
| **Total** | **222** | **278** | **500** |

The addition is balanced to within one alert per detector. AMiner received the smaller share because it already had the largest representation. The full 500 retain the original sample's detector mix in the first 222 records. The source detector comes from AIT's metadata. A Suricata alert collected by Wazuh counts as Suricata, and a Wazuh rule reading a Suricata log counts as Wazuh. Splunk is the compatible export format.

## Selection

The starting pool contained 2,467,828 deduplicated alerts. The selector reads each of the three disjoint source classifications once, excludes inherited event IDs and raw-message groups, and selects each new raw-message group at most once. Within each detector it cycles through source groups, then scenarios, then native event-label and signature combinations. Each combination contributes up to its 16 lowest SHA-256 event IDs as candidates. This makes the selection repeatable and draws examples from all eight scenarios. Source groups include the malicious attack categories, legitimate background and uncertain alerts. The original sample exhausted the source-labeled brute-force and web-attack groups. [Selector](../scripts/select_adsis_extension.py) · [Original sample](../corpus_adsis/README.md)

The detector quotas apply to the additions. Technique and classification counts depend on the evidence and describe this sample. Multiple sensors may observe a single action. [Source counts](source/summary.json)

## Review and evidence

Each alert has a reviewed classification, a reason and quotations from the alert. The source classification, native AIT labels, original filename and line are retained for comparison. An attack-window timestamp gives context. Reclassification decisions identify the activity or corroborating record that connects the alert to an attack or to background traffic.

Each assigned Enterprise ATT&CK v19.2 ID has its own name, reason, evidence excerpts and basis in `mitre_attributions`. Each assigned sub-technique includes its active parent. The per-alert index lists both. [Attributed events](events.json)

| Assignment basis | Interpretation |
| --- | --- |
| `supported` | The observed behavior or a matching observation supports the technique. |
| `scenario_context` | The review links the alert to a specific AIT attack step or related observation. |
| `telemetry_candidate` | The alert records a protocol or operation consistent with the ID. The candidate alone does not establish an attack. |

An alert can carry multiple techniques, a single technique, or an empty list with a reason when there is insufficient evidence. A legitimate classification can coexist with telemetry candidates. In a numbered receipt, the top-level `status` describes the review for directly supported techniques. A receipt with `status: insufficient_evidence` can still record contextual or candidate IDs. Use `events.json` and its `mitre_attributions[].basis` for the full set of decisions. AIT supplies event and scenario labels. The ATT&CK assignments are evidence reviews by Codex and have no independently measured accuracy.

## Files

| File or directory | Contents |
| --- | --- |
| [events.clean.json](events.clean.json) | The 500 input alerts for evaluating a mapper, with classification and attribution fields withheld. |
| [events.json](events.json) | The same alerts with the reviewed class, technique IDs, reasoning and exact evidence. |
| [adsis/clean.json](adsis/clean.json) and [adsis/attributed.json](adsis/attributed.json) | Ready-to-ingest clean and attributed files. Both preserve all 500 alert IDs and the original message of every alert. |
| [malicious/](malicious/), [legitimate/](legitimate/), [uncertain/](uncertain/) | Reviewed class views. The malicious directory also has one view for each of six attack categories. |
| [results/](results/) | Numbered reviews in event order. The first 222 retain their original proposal and review receipts. The 278 additions contain direct evidence reviews dated 11 December 2026. |
| [annotations.jsonl](annotations.jsonl) | The same 500 reviews, one JSON object per line. |
| [source/](source/) | Original normalized AIT reference rows, sampling totals and selection validation. |
| [manifest.json](manifest.json) | Base commit, input checksums, ATT&CK catalog version and review provenance. |
| [summary.json](summary.json) | Classification transitions, category totals and technique frequencies. As in the original export, `technique_counts` counts directly supported specific mappings. `all_technique_counts` includes every assigned parent and child and matches the rankings in `stats.md`. |
| [verification.json](verification.json) | Validation counts and checksums for the generated event views, annotations and statistics. |
| [stats.md](stats.md) | Rankings by technique and evidence, detector and scenario coverage, and per-alert technique index. |

## Using the 500 alerts in ADSIS

Use the clean ingestion file to exercise ADSIS's mapper on all 500 alerts. In the attributed ingestion file, 449 alerts carry source mappings and 51 legitimate alerts carry empty technique lists. The offline ingestion check covers both files. [Clean ADSIS input](adsis/clean.json) · [Attributed ADSIS input](adsis/attributed.json) · [Source validation](source/validation.json)

Eight Wazuh alerts each contain three audit records, an AVC, a SYSCALL and a PROCTITLE, with the same audit serial. The current ADSIS parser accepts one Linux audit record in its message field. For those eight alerts, the ingestion files put the AVC in `event_message`, all three records in `wazuh_audit_records`, and the exact original message in `wazuh_full_log`. The other 492 alerts are identical to the canonical records.

## Offline reproduction

From the repository root, run the following command with the same Enterprise ATT&CK v19.2 STIX bundle used by the original export. The full check replays the source selection, matches every original detector occurrence to its official AIT annotation, and tests ADSIS ingestion. It also replays the 222 saved provider assessments and the 278 direct evidence reviews and regenerates all event views and statistics. Use `--catalog`, `--adsis` and `--data-dir` to specify alternate local paths.

```bash
python3 scripts/build_adsis_extension.py --verify-selection
```

For a rebuild from the frozen records and catalog alone, omit `--verify-selection`. The rebuild retains earlier source and ingestion check results when their input checksums match.

[Original review methodology](../corpus_adsis_attributed/README.md) · [ATT&CK Enterprise bundle](https://github.com/mitre-attack/attack-stix-data/blob/v19.2/enterprise-attack/enterprise-attack.json)
