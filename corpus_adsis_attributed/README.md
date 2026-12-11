# AIT alert attributions

The reviewed sample contains **174 malicious alerts, 48 legitimate alerts and 0 unresolved alerts**. Each malicious alert has two to twelve MITRE ATT&CK IDs. The three group files partition the same 222 alert IDs in the combined file. [Malicious alerts](malicious/events.json) · [Legitimate alerts](legitimate/events.json) · [All alerts](events.json)

The original sampler targeted 30 records per group, including 30 alerts that fell inside attack windows without an event-level attack label. The classification review examined those 30 and all 30 original background candidates against detector records, matching transactions and the AIT scenario logs. The original AIT labels remain in the source references. [Sampling method](../corpus_adsis/README.md) · [Source labels](source/labels.jsonl)

| Original source group | Reviewed malicious | Reviewed legitimate | Still uncertain |
| --- | ---: | ---: | ---: |
| Malicious | 162 | 0 | 0 |
| Background candidate | 2 | 28 | 0 |
| Uncertain | 10 | 20 | 0 |

Eight of the ten malicious alerts recovered from the uncertain group belong to service scanning and two to web-shell activity. The two background candidates moved to malicious carry the same DNS file fragments as AIT-labeled observations at a second resolver. In the other direction, the complete SMB flow for a possible port scan shows a document returned by the file share. [Delayed scan alert](results/0195.json) · [Web-shell request](results/0203.json) · [DNS transfer](results/0174.json) · [File-share traffic](results/0187.json)

| Event field | What to look for |
| --- | --- |
| `reason` | A short explanation of the attribution for this alert. |
| `classification_review` | The reviewed alert class and malicious category, the original source class, the decision basis, the reason and exact excerpts from this alert. Group files follow the reviewed class. |
| `mitre_attributions` | One entry per ID with its name, reason, evidence basis and exact excerpts from the alert. Each child includes its `parent_id`. A `related_event` identifies and quotes a second alert when it supplies the evidence for a contextual child. |
| `mitre_parent_techniques` | Top-level Enterprise ATT&CK IDs assigned to this alert. |
| `mitre_techniques` | All assigned IDs, with parents first. ADSIS reads this field. |
| `mitre_label_provenance` | The final attribution `model` and the original `proposal_model`. When an AIT event label supplies the mapping, its name appears here. |

On 11 December 2026, Codex (`gpt-6`) reviewed the 222 numbered records against their alerts, AIT's labels and Enterprise ATT&CK v19.2. The export contains 508 parent and 317 child assignments. A parent and its child each count as one ID. Across the sample, 203 alerts have multiple IDs and 183 have a child. [Counts](summary.json) · [Verification](verification.json)

| Basis | Alerts | What the evidence establishes |
| --- | ---: | --- |
| `supported` | 104 | The recorded action, or a matching observation of the same action, supports the technique. |
| `scenario_context` | 70 | AIT links the event to an attack step. The reason identifies the separate evidence for the specific behavior. |
| `telemetry_candidate` | 48 | The protocol or operation makes the technique a candidate. The full classification review found a background explanation for these alerts. |

## Examples

| Alert | Attribution |
| --- | --- |
| Missing SMTP greeting in the supervisor's screenshot | AIT labels this exchange as service discovery (T1046). Its scenario table identifies active scanning (T1595) to gather network information (T1590) when selecting the intranet target. [Alert 0109](results/0109.json) |
| CPU measurement during password cracking | The alert shows one busy core. A web-shell request on the same server identifies the cracking job (T1110.002). The scenario links that job to use of the compromised host's compute resources (T1496.001). All 17 brute-force alerts link to a cracking request in their own scenario. [Alert 0031](results/0031.json) · [Brute-force alerts](malicious/brute_force/events.json) |
| DNS query carrying a spreadsheet fragment | T1048.003 identifies DNS as the exfiltration channel. T1030 describes the fixed-size data labels in fragment 212. The same client sent fragments 213 and 214 of the same file over the next 26 seconds, corroborating AIT's automated transfer (T1020). [Alert 0174](results/0174.json) |
| Web-shell request during password cracking | T1505.003 identifies the web shell, T1071.001 the HTTP transport and T1132.001 the Base64-encoded arguments. The arguments request a Unix shell script (T1059.004) to crack password hashes (T1110.002). [Alert 0140](results/0140.json) |
| Apache loopback request | T1071 and T1071.001 identify the protocol as a candidate. Apache's own message identifies this request as an internal dummy connection. [Alert 0201](results/0201.json) |

## Sources and reproduction

AIT provides detector records, event labels and a description of the simulated actions. Its scenario paper describes the target-selection scans, the hash-cracking run on the intranet host and the file fragments transferred through DNS. For the six audit command records attributed to sudo, the reason cites the separate authentication log entry that matches the host, terminal, working directory, command and second. [AIT alert data](https://zenodo.org/records/8263181) · [AIT scenario, section 3.2.3 and Table 4](https://www.skopik.at/ait/2023_tdsc-2.pdf) · [Enterprise ATT&CK v19.2](https://github.com/mitre-attack/attack-stix-data/blob/v19.2/enterprise-attack/enterprise-attack.json)

Each numbered file in `results/` holds one alert's decisions and its original `openai/gpt-4.1` provider responses. The same records appear in `annotations.jsonl`. The offline rebuild validates IDs, parent relationships, exact quotations, related alerts and the nine category views. The `source/` directory preserves the AIT reference labels and their original file and line numbers. [Rebuild instructions](../README.md#reproduce-the-export)

For alerts whose summaries omitted the original request, the classification review also used the full AIT-LDS v2 scenario archives. The reasons identify the archive, log and line numbers for those comparisons. The offline rebuild checks the saved classification quotes against the sampled alerts and regenerates the group files from the saved decisions. [AIT-LDS v2 original logs](https://zenodo.org/records/5789064)

Use `events.clean.json` to test the ADSIS mapper. ADSIS reads all 222 records in `events.json` as pre-mapped. Use `mitre_attributions[].basis` to select evidence-supported assignments for analysis.
