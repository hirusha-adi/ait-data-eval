# Reviewed MITRE ATT&CK mappings

Open [events.json](events.json) and look for `mitre_techniques`.
OpenAI Codex reviewed all 222 sampled alerts on 3 December 2026. The log evidence
and AIT context support at least one technique for 98 alerts. The other 124 have
`status: insufficient_evidence` and an empty list. Each decision has a reason
and an exact excerpt from the alert in [annotations.jsonl](annotations.jsonl).

| Example | Decision | Record |
| --- | --- | --- |
| DNS query containing a fragment of `payroll_2016.xlsx` | T1048.003, Exfiltration Over Unencrypted Non-C2 Protocol. The file-bearing query belongs to AIT's documented DNSteal transfer. | [Alert review](results/0066.json) |
| Password cracking requested through a web shell | T1110.002, Password Cracking. The decoded request identifies a hash cracker and a wordlist. Seven records show this action. | [Alert review](results/0140.json) |
| SMTP alert from the screenshot | The missing server greeting does not identify a scanning technique. | [Alert review](results/0109.json) |
| Brute-force category | All 17 are unassigned. Eleven record CPU measurements and six record unmatched HTTP responses during the cracking step. | [Category events](malicious/brute_force/events.json) |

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

In each record under `results/`, the top-level `status`, `techniques` and
`note` give the final decision. `evidence_review` identifies the reviewer,
observations and AIT event labels. Cross-record matches include the other alert
ID and an exact excerpt shared by both records. The original
GPT-4.1 suggestions and explanations are in `model_assessment`, with the provider
responses in `calls`. AIT provides no independent per-alert MITRE answer key.

Use `events.clean.json` when testing the ADSIS mapper. The attributed arrays
exercise ingestion of existing mappings. Category files contain views of the
same 222 alerts. Keep `annotations.jsonl`, `results/` and `source/` outside
ADSIS inputs. The offline rebuild checks exact quotes, the original inputs and
all nine category views. [Review counts](summary.json) · [Verification](verification.json) · [Rebuild instructions](../README.md#reproduce-the-export)
