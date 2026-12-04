# AIT alert attributions

Open the malicious sample to inspect all 162 malicious alerts. Each has two to eight MITRE ATT&CK IDs. The combined file also includes 30 background and 30 uncertain alerts. All 222 have at least one parent. [Malicious alerts](malicious/events.json) · [All alerts](events.json)

| Event field | What to look for |
| --- | --- |
| `reason` | A short explanation of the attribution for this alert. |
| `mitre_attributions` | One entry per ID with its name, reason, evidence basis and exact excerpts from the alert. Each child includes its `parent_id`. A `related_event` identifies and quotes a second alert when it supplies the evidence for a contextual child. |
| `mitre_parent_techniques` | Top-level Enterprise ATT&CK IDs assigned to this alert. |
| `mitre_techniques` | All assigned IDs, with parents first. ADSIS reads this field. |
| `mitre_label_provenance` | The final attribution `model` and the original `proposal_model`. When an AIT event label supplies the mapping, its name appears here. |

On 4 December 2026, `gpt-6.2-astra` reviewed all 222 alerts against their logs, AIT's labels and Enterprise ATT&CK v19.2. The export contains 345 parent and 260 child assignments. A parent and its child both count as IDs. Across the sample, 193 alerts have multiple IDs and 178 have a child. [Counts](summary.json) · [Verification](verification.json)

| Basis | Alerts | What the evidence establishes |
| --- | ---: | --- |
| `supported` | 98 | The recorded action, or a matching observation of the same action, supports the technique. |
| `scenario_context` | 70 | AIT links the event to an attack step. The reason identifies the separate evidence for the specific behavior. |
| `telemetry_candidate` | 54 | The protocol or operation makes the technique a candidate. These alerts supply no evidence of adversary use. |

## Examples

| Alert | Attribution |
| --- | --- |
| Missing SMTP greeting in the supervisor's screenshot | T1046 and T1595. AIT labels this exchange as a service scan. Its scenario table classifies the scan used to select the intranet target as active reconnaissance. Both IDs are parents. [Alert 0109](results/0109.json) |
| CPU measurement during password cracking | T1110 and T1110.002. The linked web-shell request identifies the password-hash cracker on the same intranet server. All 17 brute-force alerts include a link to the corresponding request in their own scenario. [Alert 0031](results/0031.json) · [Brute-force alerts](malicious/brute_force/events.json) |
| DNS query carrying a payroll file fragment | T1048 and T1048.003 describe exfiltration over DNS. T1030 describes the numbered fragment split into three 52-character data labels in this query. [Alert 0066](results/0066.json) |
| Web-shell request during password cracking | T1505.003 identifies the web shell, T1071.001 the HTTP transport, T1132.001 the Base64-encoded command arguments, and T1110.002 the requested hash cracking. [Alert 0140](results/0140.json) |
| Apache loopback request | T1071 and T1071.001 identify the protocol as a candidate. Apache's own message identifies this request as an internal dummy connection. [Alert 0201](results/0201.json) |

## Sources and reproduction

AIT provides detector records, event labels and a description of the simulated actions. Its scenario paper describes the target-selection scans, the hash-cracking run on the intranet host and the file fragments transferred through DNS. For the six audit command records attributed to sudo, the reason cites the separate authentication log entry that matches the host, terminal, working directory, command and second. [AIT alert data](https://zenodo.org/records/8263181) · [AIT scenario, section 3.2.3 and Table 4](https://www.skopik.at/ait/2023_tdsc-2.pdf) · [Enterprise ATT&CK v19.2](https://github.com/mitre-attack/attack-stix-data/blob/v19.2/enterprise-attack/enterprise-attack.json)

Each numbered file in `results/` holds one alert's decisions and its original `openai/gpt-4.1` provider responses. The same records appear in `annotations.jsonl`. The offline rebuild validates IDs, parent relationships, exact quotations, related alerts and the nine category views. The `source/` directory preserves the AIT reference labels and their original file and line numbers. [Rebuild instructions](../README.md#reproduce-the-export)

Use `events.clean.json` to test the ADSIS mapper. ADSIS reads all 222 records in `events.json` as pre-mapped. Use `mitre_attributions[].basis` to select evidence-supported assignments for analysis.
