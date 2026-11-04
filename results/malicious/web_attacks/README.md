# Web Attacks

Matched upstream event labels: webshell_cmd. Category assignment organizes the source attack labels; it does not add MITRE technique ground truth. Account switching is kept separate because changing user alone does not prove privilege escalation.

`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.

MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.

| Statistic | Value |
| --- | ---: |
| Unique alerts | 25 |
| Original rows represented | 25 |
| Duplicate rows merged | 0 |
| Earliest UTC event | 2022-01-17T11:24:14.000000Z |
| Latest UTC event | 2022-02-08T07:57:06.000000Z |

## Scenarios

| Scenario | Unique alerts |
| --- | ---: |
| fox | 3 |
| harrison | 3 |
| russellmitchell | 3 |
| santos | 4 |
| shaw | 3 |
| wardbeck | 4 |
| wheeler | 2 |
| wilson | 3 |

## Event labels

| Upstream label | Unique alerts |
| --- | ---: |
| webshell_cmd | 25 |
