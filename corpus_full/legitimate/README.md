# Legitimate alert export

Background candidates with event_label='-' and time_label='false_positive'. These are not independently verified benign. Unmatched alerts inside attack windows are in ../uncertain/.

`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.

MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.

| Statistic | Value |
| --- | ---: |
| Unique alerts | 636,035 |
| Original rows represented | 819,028 |
| Duplicate rows merged | 182,993 |
| Earliest UTC event | 2022-01-14T00:00:01.750000Z |
| Latest UTC event | 2022-02-08T23:59:46.130000Z |

## Scenarios

| Scenario | Unique alerts |
| --- | ---: |
| fox | 33,019 |
| harrison | 95,516 |
| russellmitchell | 23,872 |
| santos | 72,781 |
| shaw | 44,826 |
| wardbeck | 62,354 |
| wheeler | 153,082 |
| wilson | 150,585 |

## Event labels

| Upstream label | Unique alerts |
| --- | ---: |
