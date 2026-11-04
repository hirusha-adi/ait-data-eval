# Malicious alert export

Attack-related alerts matched to nonempty upstream event labels. Positive event labels take precedence over time windows, including the documented DNS exfiltration cases outside those windows.

`events.jsonl` uses the Splunk v3 core fields, with the original log in `event_message`. Original alert objects remain under `data/`; `additional_fields.original_file` and `original_line` locate the representative alert. `../../source_rows.jsonl` (or `../source_rows.jsonl` from a partition) preserves every original row and its final event identity.

MITRE technique/tactic fields and candidate semantic technique arrays are empty. Wazuh rule annotations are preserved separately as `additional_fields.source_mitre_annotations` and require independent review. Remove `attack_category`, `mitre_techniques`, `tactics`, `additional_fields`, and `custom_processed_data` before evaluating ADSIS.

| Statistic | Value |
| --- | ---: |
| Unique alerts | 1,817,236 |
| Original rows represented | 1,817,250 |
| Duplicate rows merged | 14 |
| Earliest UTC event | 2022-01-14T00:00:09.000000Z |
| Latest UTC event | 2022-02-08T09:15:00.830000Z |

## Scenarios

| Scenario | Unique alerts |
| --- | ---: |
| fox | 419,918 |
| harrison | 472,062 |
| russellmitchell | 10,962 |
| santos | 36,874 |
| shaw | 6,058 |
| wardbeck | 6,096 |
| wheeler | 430,550 |
| wilson | 434,716 |

## Event labels

| Upstream label | Unique alerts |
| --- | ---: |
| attacker_change_user | 100 |
| crack_passwords | 11 |
| dirb | 1,688,945 |
| dns_scan | 6 |
| dnsteal | 72,934 |
| escalated_sudo_command | 183 |
| online_cracking | 6 |
| service_scan | 258 |
| webshell_cmd | 25 |
| wpscan | 54,768 |
