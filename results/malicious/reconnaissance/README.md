# Reconnaissance

Matched upstream event labels: dirb, dns_scan, service_scan, wpscan. Category assignment organizes the source attack labels; it does not add MITRE technique ground truth. Account switching is kept separate because changing user alone does not prove privilege escalation.

`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.

MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.

| Statistic | Value |
| --- | ---: |
| Unique alerts | 1,743,977 |
| Original rows represented | 1,743,991 |
| Duplicate rows merged | 14 |
| Earliest UTC event | 2022-01-17T11:21:43.696785Z |
| Latest UTC event | 2022-02-08T07:55:50.830000Z |

## Scenarios

| Scenario | Unique alerts |
| --- | ---: |
| fox | 419,889 |
| harrison | 424,810 |
| russellmitchell | 10,927 |
| santos | 11,108 |
| shaw | 6,006 |
| wardbeck | 6,048 |
| wheeler | 430,504 |
| wilson | 434,685 |

## Event labels

| Upstream label | Unique alerts |
| --- | ---: |
| dirb | 1,688,945 |
| dns_scan | 6 |
| service_scan | 258 |
| wpscan | 54,768 |
