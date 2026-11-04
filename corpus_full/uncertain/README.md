# Uncertain alert export

Unmatched alerts inside attack windows, or alerts omitted by upstream analysis. These rows are excluded from the malicious and legitimate sets and require review.

`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.

MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.

| Statistic | Value |
| --- | ---: |
| Unique alerts | 14,557 |
| Original rows represented | 19,543 |
| Duplicate rows merged | 4,986 |
| Earliest UTC event | 2022-01-16T07:16:18.000000Z |
| Latest UTC event | 2022-02-08T11:15:00.000000Z |

## Scenarios

| Scenario | Unique alerts |
| --- | ---: |
| fox | 1,127 |
| harrison | 4,554 |
| russellmitchell | 730 |
| santos | 1,180 |
| shaw | 606 |
| wardbeck | 617 |
| wheeler | 1,592 |
| wilson | 4,151 |

## Event labels

| Upstream label | Unique alerts |
| --- | ---: |
