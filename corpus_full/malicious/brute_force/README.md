# Brute Force

Matched upstream event labels: crack_passwords, online_cracking. Category assignment organizes the source attack labels; it does not add MITRE technique ground truth. Account switching is kept separate because changing user alone does not prove privilege escalation.

`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.

MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.

| Statistic | Value |
| --- | ---: |
| Unique alerts | 17 |
| Original rows represented | 17 |
| Duplicate rows merged | 0 |
| Earliest UTC event | 2022-01-17T11:24:39.481507Z |
| Latest UTC event | 2022-02-08T07:58:16.130000Z |

## Scenarios

| Scenario | Unique alerts |
| --- | ---: |
| fox | 3 |
| harrison | 1 |
| russellmitchell | 2 |
| santos | 6 |
| shaw | 2 |
| wardbeck | 2 |
| wilson | 1 |

## Event labels

| Upstream label | Unique alerts |
| --- | ---: |
| crack_passwords | 11 |
| online_cracking | 6 |
