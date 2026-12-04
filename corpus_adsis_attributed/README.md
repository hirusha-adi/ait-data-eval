# Reviewed MITRE ATT&CK mappings

Every alert in [events.json](events.json) has a nonempty `mitre_parent_techniques`
array. A parent is a top-level Enterprise ATT&CK ID such as T1110. The
`mitre_techniques` array used by ADSIS lists these IDs first, followed by any
evidence-supported sub-techniques. The category files contain the same fields.

On 4 December 2026, OpenAI Codex assigned 279 parents across all 222 alerts.
Each event contains the reason and exact log excerpts under
`mitre_label_provenance.parent_attribution`. Its `basis` explains what the
assignment means.

| Basis | Alerts | Interpretation |
| --- | ---: | --- |
| `supported` | 98 | A reviewed technique supports this parent directly or through an official ATT&CK child relationship. |
| `scenario_context` | 70 | An AIT attack-event label identifies the associated activity. One alert inherits this context from a second record of the same network event. |
| `telemetry_candidate` | 54 | The protocol or operation is relevant to this parent. The alert supplies insufficient evidence of adversary use. |

| Example | Decision | Record |
| --- | --- | --- |
| DNS query containing a fragment of `payroll_2016.xlsx` | T1048 with child T1048.003. The query carries part of a file in the documented DNSteal transfer. | [Alert review](results/0066.json) |
| Password cracking requested through a web shell | The parents include T1110 with child T1110.002. Seven requests identify a hash cracker and a wordlist. | [Alert review](results/0140.json) |
| SMTP alert from the screenshot | T1046, Network Service Discovery. AIT's `service_scan` label supplies the context for this missing greeting. | [Alert review](results/0109.json) |
| Brute-force category | All 17 carry T1110, Brute Force. Eleven CPU measurements and six unmatched HTTP responses belong to AIT-labeled cracking activity. They do not identify a child. | [Category events](malicious/brute_force/events.json) |
| Apache loopback request | T1071, Application Layer Protocol, is a telemetry candidate. Apache identifies the HTTP request as an internal dummy connection. | [Alert review](results/0201.json) |

## Evidence and provenance

The review used each original log message, the authors' alert-level attack label
when available, and their description of the simulated activity. All 222 clean
records matched their source file and line across AIT's 16 raw alert files. For encoded
fields, the reviewer interpreted the Linux audit hexadecimal command or the
URL-escaped Base64 argument in the web request. A recorded request supports an
attempt. Its HTTP response alone cannot establish that the requested operation
succeeded. IDs, names and child-to-parent relationships use Enterprise ATT&CK
v19.2. [AIT alert data](https://zenodo.org/records/8263181) · [AIT scenario, section 3.2.3](https://www.skopik.at/ait/2023_tdsc-2.pdf) · [Pinned MITRE catalog](https://github.com/mitre-attack/attack-stix-data/blob/v19.2/enterprise-attack/enterprise-attack.json)

The original AIT categories describe how each alert was selected. Two background
candidates contain the same full DNS query names at the same timestamps as
attack-labeled events seen on other resolvers. Their review records link to the
matching alerts. [First DNS match](results/0173.json) · [Second DNS match](results/0174.json)

In each record under `results/`, `parent_attribution` holds the parent decisions.
The top-level `status`, `techniques` and `note` preserve the specific technique
review from 3 December. It found 155 supported assignments across 98 alerts.
`evidence_review` identifies the reviewer, observations and AIT event labels.
Cross-record matches cite the other alert ID and shared evidence. The original
GPT-4.1 suggestions and explanations are in `model_assessment`, with the provider
responses in `calls`. AIT provides no independent per-alert MITRE answer key.

ADSIS reads all 222 attributed alerts as pre-mapped. Use `events.clean.json`
when testing its mapper. For evidence-supported parent counts, filter on
`mitre_label_provenance.status == "supported"`. The consolidated receipts are
in `annotations.jsonl`. Keep this file, `results/` and `source/` outside ADSIS
inputs. The offline rebuild checks every parent ID, the evidence quotes, the
original inputs and all nine category views. [Review counts](summary.json) · [Verification](verification.json) · [Rebuild instructions](../README.md#reproduce-the-export)
