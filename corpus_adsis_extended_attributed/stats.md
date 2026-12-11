# ATT&CK technique frequencies in the extended AIT sample

Among the 350 reviewed malicious alerts, **Active Scanning (T1595)** was the most frequent parent technique, appearing on 113 alerts (32.3%). **Local Accounts (T1078.003)** was the most frequent sub-technique, appearing on 73 alerts (20.9%). [Reviewed events](events.json)

Across all 500 alerts, **Application Layer Protocol (T1071)** was the most frequent parent technique, appearing on 120 alerts (24.0%). **Local Accounts (T1078.003)** was the most frequent sub-technique, appearing on 73 alerts (14.6%).

Of the 120 assignments for Application Layer Protocol, 32 were directly supported, 0 relied on scenario context and 88 were telemetry candidates.

## What was counted

The first 222 alerts come from the original attributed sample. The other 278 were sampled by detector from the deduplicated full corpus. Frequencies describe this sample. Each alert contributes at most one count per ID. A parent and its child each count once when both are assigned. Two detectors may observe the same activity. The reviews use Enterprise ATT&CK v19.2. [Sampling and review](README.md) · [Review date and catalog checksum](manifest.json)

| Reviewed classification | Alerts | Technique assignments | Distinct ATT&CK IDs | Median IDs per alert | Alerts with no IDs |
| --- | --- | --- | --- | --- | --- |
| Malicious | 350 | 1328 | 43 | 3 | 0 |
| Legitimate | 150 | 164 | 9 | 1 | 51 |
| Uncertain | 0 | 0 | 0 | — | 0 |
| All alerts | 500 | 1492 | 46 | 3 | 51 |

| Sample | Alerts | Malicious | Legitimate | Uncertain | Assignments | Alerts with multiple IDs |
| --- | --- | --- | --- | --- | --- | --- |
| Original | 222 | 174 | 48 | 0 | 825 | 203 |
| Added | 278 | 176 | 102 | 0 | 667 | 207 |

### Source classification and review outcome

The reviews classified the originally uncertain alerts as 30 malicious, 60 legitimate. Among the additions, the corresponding counts were 20 malicious, 40 legitimate. Each alert’s classification review contains its reason and evidence. [Classification totals](summary.json) · [Numbered reviews](results/)

| Source classification | Malicious | Legitimate | Uncertain | Source total |
| --- | --- | --- | --- | --- |
| Malicious | 318 | 0 | 0 | 318 |
| Legitimate | 2 | 90 | 0 | 92 |
| Uncertain | 30 | 60 | 0 | 90 |

## Frequency by technique

Each row counts distinct alerts, sorted by frequency across the sample and then by ATT&CK ID. The malicious column counts alerts in the reviewed malicious class. The three evidence columns sum to the all-alert count.

- **Supported** means the alert or a matching observation shows the behavior.
- **Context** means the technique relies on an AIT attack step or corroborating record.
- **Candidate** means the observed protocol or operation makes the technique plausible.

### Parent techniques

27 distinct IDs account for 946 assignments.

| ATT&CK ID | Technique | All alerts | Malicious | Supported | Context | Candidate |
| --- | --- | --- | --- | --- | --- | --- |
| T1071 | Application Layer Protocol | 120 | 32 | 32 | 0 | 88 |
| T1595 | Active Scanning | 113 | 113 | 76 | 37 | 0 |
| T1078 | Valid Accounts | 79 | 74 | 50 | 24 | 5 |
| T1020 | Automated Exfiltration | 72 | 72 | 42 | 30 | 0 |
| T1048 | Exfiltration Over Alternative Protocol | 72 | 72 | 56 | 16 | 0 |
| T1548 | Abuse Elevation Control Mechanism | 66 | 66 | 28 | 38 | 0 |
| T1046 | Network Service Discovery | 61 | 58 | 22 | 36 | 3 |
| T1030 | Data Transfer Size Limits | 56 | 56 | 56 | 0 | 0 |
| T1592 | Gather Victim Host Information | 39 | 39 | 35 | 4 | 0 |
| T1059 | Command and Scripting Interpreter | 32 | 32 | 32 | 0 | 0 |
| T1132 | Data Encoding | 32 | 32 | 32 | 0 | 0 |
| T1505 | Server Software Component | 32 | 32 | 32 | 0 | 0 |
| T1003 | OS Credential Dumping | 29 | 29 | 11 | 18 | 0 |
| T1590 | Gather Victim Network Information | 29 | 27 | 1 | 26 | 2 |
| T1110 | Brute Force | 24 | 24 | 7 | 17 | 0 |
| T1087 | Account Discovery | 18 | 18 | 12 | 6 | 0 |
| T1083 | File and Directory Discovery | 17 | 17 | 1 | 16 | 0 |
| T1496 | Resource Hijacking | 11 | 11 | 0 | 11 | 0 |
| T1105 | Ingress Tool Transfer | 10 | 7 | 7 | 0 | 3 |
| T1213 | Data from Information Repositories | 9 | 9 | 9 | 0 | 0 |
| T1555 | Credentials from Password Stores | 9 | 9 | 9 | 0 | 0 |
| T1095 | Non-Application Layer Protocol | 7 | 7 | 7 | 0 | 0 |
| T1018 | Remote System Discovery | 3 | 0 | 0 | 0 | 3 |
| T1518 | Software Discovery | 3 | 3 | 1 | 2 | 0 |
| T1005 | Data from Local System | 1 | 1 | 1 | 0 | 0 |
| T1016 | System Network Configuration Discovery | 1 | 1 | 1 | 0 | 0 |
| T1552 | Unsecured Credentials | 1 | 1 | 1 | 0 | 0 |

### Sub-techniques

19 distinct IDs account for 546 assignments.

| ATT&CK ID | Technique | All alerts | Malicious | Supported | Context | Candidate |
| --- | --- | --- | --- | --- | --- | --- |
| T1078.003 | Local Accounts | 73 | 73 | 49 | 24 | 0 |
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | 72 | 72 | 56 | 16 | 0 |
| T1548.003 | Sudo and Sudo Caching | 66 | 66 | 28 | 38 | 0 |
| T1595.003 | Wordlist Scanning | 55 | 55 | 54 | 1 | 0 |
| T1071.001 | Web Protocols | 50 | 32 | 32 | 0 | 18 |
| T1071.004 | DNS | 40 | 0 | 0 | 0 | 40 |
| T1132.001 | Standard Encoding | 32 | 32 | 32 | 0 | 0 |
| T1505.003 | Web Shell | 32 | 32 | 32 | 0 | 0 |
| T1003.008 | /etc/passwd and /etc/shadow | 29 | 29 | 11 | 18 | 0 |
| T1110.002 | Password Cracking | 24 | 24 | 7 | 17 | 0 |
| T1592.002 | Software | 21 | 21 | 17 | 4 | 0 |
| T1059.004 | Unix Shell | 14 | 14 | 14 | 0 | 0 |
| T1496.001 | Compute Hijacking | 11 | 11 | 0 | 11 | 0 |
| T1087.001 | Local Account | 9 | 9 | 3 | 6 | 0 |
| T1213.006 | Databases | 9 | 9 | 9 | 0 | 0 |
| T1518.001 | Security Software Discovery | 3 | 3 | 1 | 2 | 0 |
| T1595.002 | Vulnerability Scanning | 3 | 3 | 3 | 0 | 0 |
| T1590.002 | DNS | 2 | 0 | 0 | 0 | 2 |
| T1552.001 | Credentials In Files | 1 | 1 | 1 | 0 | 0 |

## Where the assignments came from

| Reviewed group | Alerts | Assignments | Supported | Context | Candidate | Distinct IDs |
| --- | --- | --- | --- | --- | --- | --- |
| Account switching | 50 | 100 | 80 | 20 | 0 | 2 |
| Brute force | 17 | 56 | 0 | 56 | 0 | 4 |
| Data exfiltration | 72 | 272 | 210 | 62 | 0 | 4 |
| Legitimate | 150 | 164 | 0 | 0 | 164 | 9 |
| Privilege escalation | 66 | 277 | 105 | 172 | 0 | 11 |
| Reconnaissance | 113 | 316 | 208 | 108 | 0 | 7 |
| Web attacks | 32 | 307 | 307 | 0 | 0 | 21 |
| Total | 500 | 1492 | 910 | 418 | 164 | 46 |

410 alerts have multiple assigned IDs, including parents and children. 51 have no assigned ID. [Review totals](summary.json)

### Examples from the added alerts

| Evidence | Classification | Detector observation | Example assignment | Review |
| --- | --- | --- | --- | --- |
| Supported | Malicious | AMiner: New cred_acq parameter combination in Audit logs. | Valid Accounts (T1078) | [0223](results/0223.json) |
| Context | Malicious | AMiner: New ip address in DNS logs. | Automated Exfiltration (T1020) | [0224](results/0224.json) |
| Candidate | Legitimate | AMiner: High entropy in DNS domain. | Application Layer Protocol (T1071) | [0276](results/0276.json) |
| Insufficient evidence | Legitimate | AMiner: CPU value deviates from average in monitoring logs. | No ID assigned | [0225](results/0225.json) |

## Detector and scenario coverage

| Source detector | Original | Added | Total | Malicious | Legitimate | Uncertain |
| --- | --- | --- | --- | --- | --- | --- |
| AMiner | 116 | 92 | 208 | 176 | 32 | 0 |
| Wazuh | 56 | 93 | 149 | 101 | 48 | 0 |
| Suricata | 50 | 93 | 143 | 73 | 70 | 0 |

| AIT scenario | AMiner | Wazuh | Suricata | Alerts |
| --- | --- | --- | --- | --- |
| fox | 23 | 20 | 15 | 58 |
| harrison | 28 | 19 | 30 | 77 |
| russellmitchell | 29 | 17 | 15 | 61 |
| santos | 27 | 19 | 33 | 79 |
| shaw | 25 | 21 | 10 | 56 |
| wardbeck | 27 | 17 | 12 | 56 |
| wheeler | 26 | 18 | 15 | 59 |
| wilson | 23 | 18 | 13 | 54 |

Alert dates run from 2022-01-14 through 2022-02-08 UTC. [Source records](source/labels.jsonl)

To reproduce the rankings, group `mitre_attributions` by `id` and `basis` and count distinct `event_id` values. Use `classification_review.classification` to filter the malicious alerts. The category files contain alternate views of the same alerts. [Canonical events](events.json) · [Verification totals](verification.json)

## MITRE ATT&CK techniques by alert ID

The source system is the detector that generated the alert. Wazuh collected 143 alerts from Suricata’s EVE log, and Wazuh rules generated 12 alerts from Suricata’s `fast.log`. The export uses a Splunk-compatible schema. An em dash means the review assigned no technique. [Source records](source/labels.jsonl)

| Source system | Alert count | Share of all alerts |
| --- | --- | --- |
| AMiner | 208 | 41.6% |
| Wazuh | 149 | 29.8% |
| Suricata | 143 | 28.6% |
| Splunk | 0 | 0.0% |
| Total | 500 | 100.0% |

| Alert ID | MITRE ATT&CK technique IDs | Source system |
| --- | --- | --- |
| 170d15d13c4a5b19148bcd420ee5f18cea60d06d8adc756b4e9f40fa73a3a57f | T1078, T1078.003 | AMiner |
| d7793f2e6a79ba70fb8a03fee46bc82f75b4fb84f07b7f1232a1fd511c66af50 | T1078, T1078.003 | AMiner |
| 711f2cda68797b710c344e5dc73eb23546541a785fda56d1c9d018e43fda686d | T1078, T1078.003 | AMiner |
| 92a45a7575576ffe709cbfd12cc30a000224c8f8c5a795538728d16e7a811f01 | T1078, T1078.003 | AMiner |
| 6e1a2b0868c6b3cdf7795840eb8aa17208664074922f249a181d46833425cd7f | T1078, T1078.003 | AMiner |
| ba8326cd721dcd642eca276accdbf7a5737f8111c61b1c59bcdebfb57f1cdc90 | T1078, T1078.003 | AMiner |
| 97d7dbe70f99bd9d15ba89adf2920c66726975e5a608ef0b7cf014b05a5fe20a | T1078, T1078.003 | AMiner |
| b6b58e4b3371af6ea44a456cf3015c42525a16f81bf62bf8088480e2a8b44941 | T1078, T1078.003 | AMiner |
| e8a918be479d5fc7a4ca29efde231d64504d0de95cf89354b939d4d33a802720 | T1078, T1078.003 | Wazuh |
| 2eb51a67b19e657fa7f0e4c4310189967924b5a377ee662e711a977d76cde789 | T1078, T1078.003 | Wazuh |
| 3a2120e0e6d2586c9f310265ed0adb950772c96c205d65b9c41f6ecf23ff8528 | T1078, T1078.003 | Wazuh |
| 44cfcaaf7f83e27ae5c74409831c62eeb8134516492d871ebd35010af56e81f1 | T1078, T1078.003 | Wazuh |
| 103a601a821055c221104206b174dfdfaa5ddd739328d5c3c941e436ee7f9020 | T1078, T1078.003 | Wazuh |
| 55aad892557a95ff81b73c3f8934a23f7fc388903d76d786753cc599c67ed5ac | T1078, T1078.003 | Wazuh |
| 301d29c4d2acb1d65dcdf5cef23b81260dfedd39e6459849ba8aac731fed5d43 | T1078, T1078.003 | Wazuh |
| ff86a3cae79e85c7aa7cb81b244c016229a60c5162593bf07f2656a4690f6ee9 | T1078, T1078.003 | Wazuh |
| d87f25d334de9be9b41ff70b4c012a507028aecb6a7d0d213f66a1b0e332bb7e | T1078, T1078.003 | AMiner |
| 231d591cae7957423a128df0cb04b4a67d51362030769b430b982f7cb25bc135 | T1078, T1078.003 | AMiner |
| ea0a468b853da10a5bd44e53e4a15b07840c893de5a86a69fd2b5f8a03af5d37 | T1078, T1078.003 | AMiner |
| 595c2b5904252fd9a8e7271b98ffad216295b85e7f558cb4a6a54b2a066caa3d | T1078, T1078.003 | AMiner |
| 663f94567118b09ce6743d70bbaa06a368869a08b19d5702ee2618e76a730884 | T1078, T1078.003 | AMiner |
| caabe598eb3ddbb55e49223af5c4170bbb8bf26bf27fd66e559766bb3f7d4d5c | T1078, T1078.003 | AMiner |
| d7a44898712bcaf68f216756497c37e2619ac7f848d2e4a272259ff70d8c6cc1 | T1078, T1078.003 | AMiner |
| eacd438449dc38f924a4ce3ebd11ed33fd8c6a27f23aa29a7fd76b5df7ea476c | T1078, T1078.003 | AMiner |
| 58e1c6f3c48a8071ae5d88a3a1e0c1d8c80afa06dc759c63d1674faaeb10815f | T1078, T1078.003 | Wazuh |
| 6f853178bc191b55b0ab8db3d2b9a009e608f52148ed868e6b86920ae5c9c682 | T1078, T1078.003 | Wazuh |
| ea3eb31cbf34291078fe7198ca113c08063e21ec5bfca5c51fede17436f05e70 | T1078, T1078.003 | Wazuh |
| e0b16f351638adb684d693a5fd5ee55221635e96076361197c54fd50b340b43e | T1078, T1078.003 | Wazuh |
| 15303de9aabb94b2d7d3a4af98716b78c05bd6c5db81f5ef7260634359e342bf | T1078, T1078.003 | Wazuh |
| cea2da6af0afd2fc91783ee31c79d06c0eb1a068d6e36d18b6234fe632438c27 | T1078, T1078.003 | Wazuh |
| 28437f6260236485dfc6794248989c48eb9744cfeb62ea19c1d31b19fb67401b | T1110, T1496, T1110.002, T1496.001 | AMiner |
| 3b4e5caf9bddde92b29100e399967ee91e90d2a42cdc9305147389c5725896ec | T1110, T1496, T1110.002, T1496.001 | AMiner |
| 7887746998740528ceab127c5b160921e5225bc36c59a3cda6e275904d3c8261 | T1110, T1496, T1110.002, T1496.001 | AMiner |
| ec66c24c08b4369819a7e564e0305a0503ebf96b662f1fa24f85e6f47e93b02e | T1110, T1496, T1110.002, T1496.001 | AMiner |
| bad821a7c6ee6cfddb952061f8e42850c3aa2db12337b6b0fe0032bbb3280abc | T1110, T1110.002 | Suricata |
| 64d80c49d30fcc67a2affa1c225022208ddfeef46edf52dfe494f05adb993b22 | T1110, T1110.002 | Suricata |
| 818b48fb2feae0464d4fc7471d9c5afa36f4c8284f321b46ac29b63c3b972499 | T1110, T1496, T1110.002, T1496.001 | AMiner |
| fe6a5a99d7431cae426b3346c366dc2f4fc8bd430e41ae60da4c8430a746300e | T1110, T1496, T1110.002, T1496.001 | AMiner |
| 3afedc7818aed2077a7e149bcaabbe7bc10a1bc8d9d55e1962f95db12c33b8df | T1110, T1496, T1110.002, T1496.001 | AMiner |
| 5cde40f815e459f04a5f5f2f25bf1d02d6906115f26e9fe6f45a55a96e58dc54 | T1110, T1496, T1110.002, T1496.001 | AMiner |
| 86c4dd2d4c393b2a8411e275d5b8946d261aa095d8e0df7010dc7e7cc117ffa5 | T1110, T1496, T1110.002, T1496.001 | AMiner |
| f5d140d452cdcbae102dfb347e953d26bd264f4e2f8ee7fcb0acf9f4782b9707 | T1110, T1496, T1110.002, T1496.001 | AMiner |
| f290cf22a73ce5b87a660df181e896baf81eb99e423114414b838c548a0c3f94 | T1110, T1110.002 | Suricata |
| e16c7d6e6b0759bb1d0cf164222f04c578c6f9ba02e216224f350e0cf1807b35 | T1110, T1110.002 | Suricata |
| e8096f5459d5559ecac31d6a805aa806b5f48616f81ffcb181fa114114d82d8d | T1110, T1496, T1110.002, T1496.001 | AMiner |
| 9ae03b77fa27fa664f207926b65862d0145ca916108ed4c50e031768ab157fbc | T1110, T1110.002 | Suricata |
| bedeb3474f3a041b238d8ec64cab17bd6472cf811ddf673f37e290230c705d3e | T1110, T1110.002 | Suricata |
| 2246c91fae038a2dc7910a7649f958c572b4c01d685be0fb30d70d20863f0705 | T1048, T1020, T1048.003 | AMiner |
| 5e90094252186c76df4f0707a198f1cc56ad5cf32b04fda958b0a01f178cc910 | T1048, T1030, T1020, T1048.003 | AMiner |
| 28fc1bdbdb4237922b2881ce5a474dc96f458d444641b1c74f9152a201f30e1e | T1048, T1030, T1020, T1048.003 | AMiner |
| e50f448d01aa8ac15aceadd52f3745e9c13ea70b09dce1a4e5c3012e28ffde79 | T1048, T1030, T1020, T1048.003 | AMiner |
| c08b08be71ec6207583b6613f51727076a8e95bc0a8e7c4fc1095ce4933f8913 | T1048, T1030, T1020, T1048.003 | Suricata |
| a98a3b2141b99f4c601591b6c29ed5034a287e8be5e7a3ac6c3ba6823da65df9 | T1048, T1030, T1020, T1048.003 | Suricata |
| 3bbba547fa4626ef1a3dfc99225d4f53942850d8339f911fa724826874d83294 | T1048, T1030, T1020, T1048.003 | AMiner |
| 65b869f3a80a9c5bfe1186b49e328f793f8ee236e5efc6010fc1e3e5ce27d868 | T1048, T1030, T1020, T1048.003 | AMiner |
| c81e17cc758209be889bc4ce795cb069a1cf8cc3f1f83defd79ba4e76c4a9b13 | T1048, T1020, T1048.003 | AMiner |
| c4e03355e3b9cf613483adf28be0ff35f5419f257e59aa15195d3bf45acfea69 | T1048, T1020, T1048.003 | AMiner |
| ef4938349f5a7a35a993154d0211e2b3156844ce6c6998e75624f54ef60a4163 | T1048, T1020, T1048.003 | AMiner |
| 9c3a7ebb576ee709afc4c64678d3b0c727e889364ea1e0dadf96afbf2fea75fa | T1048, T1020, T1048.003 | AMiner |
| 73981968a1a262fa1fd71a2f941abe8e0f6c2f65c857aad76fea92530f7192c6 | T1048, T1030, T1020, T1048.003 | AMiner |
| ae899f9b907ea7095bcbf2c4da3d41d899c41d94ad28d332aa2c37d487461803 | T1048, T1030, T1020, T1048.003 | AMiner |
| ae59e99ff3d339415069e70713c75df77b379d7217a20cbc131e2c7dcb2d1460 | T1048, T1020, T1048.003 | AMiner |
| 1db6f0de8f80c41ed909fa12d6d4daf4f566abd43bf062ea9f817f9f43f8aaa3 | T1048, T1020, T1048.003 | AMiner |
| fb601e2aa475929743cc399ec4ce89394802aa01b06afd34aa5f2bd2e704a1f4 | T1048, T1030, T1020, T1048.003 | AMiner |
| fd9d786a5abdc61dc3a094ba0d9d9d76da4b02e60b464a4622c93e198eacf723 | T1048, T1030, T1020, T1048.003 | AMiner |
| a41b012286b1c8c3bf4c7f7ee30d6d5660641852015eb7a8ff297df336d868f5 | T1048, T1030, T1020, T1048.003 | AMiner |
| 7281fd1fe341f5b710cd9c36065e93cd266e8b6e941287c8923299db0e3128fa | T1048, T1030, T1020, T1048.003 | Suricata |
| a7b15bc2868160115f601887caeface632c16aad390a96b07612673b6473bf7f | T1048, T1030, T1020, T1048.003 | Suricata |
| 46b8fbe4ae6f57f4f42a1d611c62c7e94dc71c0e1884a063362d13666f099204 | T1048, T1030, T1020, T1048.003 | AMiner |
| f06a7c45a2115c18691219d6b939874d972be34fcf74ebb1c74e3582f33ea433 | T1048, T1020, T1048.003 | AMiner |
| 0cadc47e443863834b414a5bcd5d371e8867f0fa41f81e284dec8b1205c80e34 | T1048, T1020, T1048.003 | AMiner |
| 7c6dc2f1fc5f50b87081e4b6238bec75810fbde2e42c4cbc03cf1690c3861979 | T1048, T1020, T1048.003 | AMiner |
| 602571e0e64801b1e5721eb1c77812372de3221a3d201c1cbb6a9191faa43c17 | T1048, T1020, T1048.003 | AMiner |
| 3ca200f02ad2d375f730fcbc245530a99a513994e1483d8aaeddc5573f3c84a4 | T1048, T1020, T1048.003 | AMiner |
| d2225f59b20cdaa5fdb1a8114628efed6f513a4def364ca277117e7ccfb1be14 | T1048, T1020, T1048.003 | AMiner |
| 24407f875cddf9d2e37cf5df8148c1e822de943f339fee218485579d3ac26da3 | T1048, T1020, T1048.003 | AMiner |
| cfef3950129f1a9456b81eecc9f3f3dc7a72b9495c9b52734b49e83f1e2538b8 | T1048, T1030, T1020, T1048.003 | AMiner |
| 389f0d44430a0a8587797ee1547cdb10893b081334d97c66f744ec8e3dff0e94 | T1548, T1083, T1548.003 | AMiner |
| c983d545b23c5964c6cacb4225df36ab2353bb2ff0e4ceb6f7eb7b91da01d532 | T1548, T1518, T1548.003, T1518.001 | AMiner |
| 71f9a56c15d4ffad938aab5f50ee7fddfe73096b937b360262955c8569bd0667 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| bd8eeea43f527468777b0e8b2a939d75df5928b1916f2f48900ba7b707f65a74 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| a90c9a684f6697321fcdd2197d0e24830b7582702e7ff3136416c18e7355a46f | T1548, T1003, T1548.003, T1003.008 | AMiner |
| 3cf466d1b80bb3072d1937abb7855c7ebb3938c53c4c59964a51e85bd8186055 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| 319d949aa68e0cfa25051fca9b9bd58358ba8ecb2e6a651f6ca359f66fbc1b8a | T1548, T1083, T1548.003 | Wazuh |
| a85714ce4685d8a89e5f1c2fa2e7b121a732449db592844737f19cbaf2f0014f | T1548, T1083, T1548.003 | AMiner |
| c14d0dc2b6e9dc608a045997a7ad198ecd72ec6a834d30b4eeec79fbba30a77c | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| 9ae15192be2d55eb32650d92222a3535396696cd3f72652034f0191cb0cdf0b7 | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| abd4812bf0ca214aa89eed0560ac2beafaf4109ced1085606b09c3ccd00c9aa8 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| d9698716a4907b78a0afa07111629f9c6428a23f40be74e55ed1efe40edf97d1 | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| 71a50a48a41f9b9102f603c71f9815244d849e7fab157fccd6ac4c5187e95553 | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| ef9ff3e4d9232dc450d04969dade528fd5dbde0c306ceea7a897529f29e1c1e7 | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| a6d7bb82c826a5d09c342de830632cee8477e49a85512ccf5d4c85b1bedd2461 | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | Wazuh |
| 0552cbebe3660c6a34099bfc4aa95c8b64a27be68ae6fef19b4d1a9e87c48bb0 | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| e304c59a201276513f536f3e0f531304d9bf0160ad78e53836c24f5237e8e9b4 | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | AMiner |
| 15c01a2ab5552361bd5392b64bb72cb83b1568d4ea9ea0f0c7962cb7f2e3d8f3 | T1548, T1087, T1548.003, T1087.001 | Wazuh |
| 92386d653c8e4c29d0b4eeb2c9564803802b49a433f41f44a890f25ac55004fe | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | AMiner |
| b7573ec16d64c13caa92246f935f2f17d6d7957d6caae389cb5a71f6bbb2ce26 | T1087, T1548, T1078, T1087.001, T1548.003, T1078.003 | AMiner |
| 1d83e220df462902e76adc1a87cb6e637cad6ccb1293c88b0fe6a3a2229ee62d | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | AMiner |
| af1c7939193f1722e454534ff023a8cf305393666024261de445cfa1723dd0aa | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | AMiner |
| 1e3b0b5abe4e6e52b8be6fc4e06b7ba2ca3a6cd88eddc3daf807b8282171d602 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 79f906b09a9b647816d8382e0b77d6d7e87b260c72df23e8347187bb09ddd3d6 | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | AMiner |
| d58e9a3641f3c7e72e06e8c4c960d6c59f15d9c63e13668796835dc3f6f8a3cf | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 65a2e853f7a5cf6a5cbbe619ed6cd96e989913ab0a74b04bf7653cde9c4eab52 | T1087, T1548, T1078, T1087.001, T1548.003, T1078.003 | Wazuh |
| 612b147ffda9f7a45d0c99f1292fa798264eb54cb38e9c67f6d58f5a04a3e339 | T1003, T1548, T1078, T1003.008, T1548.003, T1078.003 | Wazuh |
| b84eb77e1e67dbd3e9df08712e09a6521f3a3a23361be6dafb5a9ced7a55103d | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 5a21546df99bbe851fe601435307185917bbf8fb8655d5806426418f9d2af1a5 | T1548, T1083, T1548.003 | Wazuh |
| 28cda79eb9979fdd03b0b1e92770d6e4cdfbcc4c86f82359c67e0fb4bf8c5187 | T1548, T1083, T1548.003 | Wazuh |
| c23ef80088854a015465fde6b2995d1741e49333c7320ffe777f0c9e47928066 | T1595, T1592, T1595.003, T1592.002 | AMiner |
| 15be1507a6e73b95c770682ed5dc124fc44eaca2a2bc46da2cb39d8580e90b65 | T1046, T1595, T1590 | Suricata |
| ea2a77056631a8070b040aba09e7e596d373c7f549815ea679d798c6d45d7918 | T1046, T1595, T1590 | Suricata |
| 286d004351f62ab98b5a6ea8fdca9a8ead8bb0dbf63118657773f3cf36875a45 | T1046, T1595, T1590 | Suricata |
| 13001201af4441748faf9eed06e7c93b101be16cea6f45cf4f42455af15385a9 | T1046, T1595, T1590 | Suricata |
| f04d14f9a0a893e1c2bc99fa2d6498eeffe0fabcd8438f039fd459cf1efac3b3 | T1046, T1595, T1590 | Suricata |
| 01fb9824e57eae2a15b55d46a0b9d21f3c352b8e2d8996b1ebf129b74cd5403f | T1046, T1595, T1590 | Suricata |
| 6e4a1dadc67901e99e0b800ea6001905c84f3f16d65b3702749e04572c436b8b | T1046, T1595, T1590 | Suricata |
| e9eff3729e2f7ff2e776ac6cceac51117c544a16a2c97dc0c933980bdef063a0 | T1595, T1592, T1595.002, T1595.003 | Wazuh |
| f34eaa37e104331345dbde4c2da04a75b61d9e8ba9a4397a1622476cc52e2327 | T1595, T1592, T1595.003, T1592.002 | AMiner |
| 242122968f8236bd7b6ef714875fe6f29fe66a4f2c586c15be0ebbf225a1f610 | T1595, T1592, T1595.003 | AMiner |
| d4357d452b2a91d679f9630fe3b165d60f50e829851204084ecced21e1ca60c4 | T1595, T1592, T1595.003 | AMiner |
| aa1b772215e43d57925f3a74145e9965196d36adcd9f414f6a59c41a9122c479 | T1595, T1592, T1595.003 | AMiner |
| 3d118f2a42314fc900f7afd286fb1296318e76be8145ea0ffd03ca7a0317133a | T1595, T1592, T1595.003 | AMiner |
| 0bce19b4e55386f96c33d5add54f2e2928ec458e57b3bf492bcff1693aad0647 | T1595, T1592, T1595.003 | AMiner |
| 929d9b1b014b3781b310ec15df2c8bebcd372eaf0387d21dbffc8965baa17079 | T1595, T1592, T1595.003, T1592.002 | AMiner |
| 225e54f904b226ce4b266b8eedeebe260569b2608f3a001b03ceec50ce124ab6 | T1595, T1592, T1595.003 | AMiner |
| d8007161335f04471d8558291621bfaf6e8c33a8b984b24b1d0de34786d4662d | T1046, T1595, T1592, T1592.002 | Wazuh |
| 2a4b104c861e008dbfd20da9ff1818b156afdcfa876d8be0733c33f4e8c841d2 | T1595, T1592, T1595.003 | Wazuh |
| d40a975a981f62dc6837307d1004393544743f00e9e93ebef12033d3d44197c1 | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| 815c72ef3434479d08544534b1e791aebf8536614c2c98a7277bb4559872fc0b | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| ff84c76c3da6626b9e6b7395ee3e657aca3579d0b91211eafc146e84030770da | T1595, T1592, T1595.002, T1595.003 | Wazuh |
| f0b982f41e158249d0a44f5ceb5ffa15f011f05c317ff2043efbcd841b9397f6 | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| 9bb608cdef6ff96c4fa2e42316dc296e37726e0028651a341f5eaa7c0b3c1b79 | T1595, T1592, T1595.002, T1595.003 | Wazuh |
| 831eb896ce153fcbf28788c3c865d7f7f20dd448a49878e898164f4baa60a8ea | T1595, T1592, T1595.003 | Wazuh |
| 20b374ff7270e6a170a659bb69a69d65434e7a962e1b2cdf6bc3cd28135f7025 | T1046, T1595, T1590 | Suricata |
| 46aa4ee5ee07458bb1ab8fac2560a039b746d5a7cc1b6dfbbe11cf6936c1483e | T1046, T1595, T1590 | Suricata |
| f09e1712c8a9f3dc267a57a37f07abd140fa00f7ba49207ec71aaf97708d54b9 | T1046, T1595, T1590 | Suricata |
| 1ac65b97b4e10d54889cce45f731f1f7cd9e77df80ba078e7a45e94496f53c4f | T1046, T1595, T1590 | Suricata |
| 7ca0a3746c0355b7b22af4c768722db6c3341972963a009c47ea34da2a203fad | T1046, T1595, T1590 | Suricata |
| 6a42efb0b1068edea078b68484d65fa7e635a131776fc40993b8f969b3c29ea5 | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| fa03ad3564681227fdd9eec3bbf24bb773f5ac1f34f01d2dae8692839b4cdd02 | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| bb179e3806df187866cd1bfbcd033853dfaa55a32df052663807de4be0c30207 | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| dd3106446a7ae19545fe58d931e46d92c48297a03df8c7a225a4721b5c5ce7bb | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1078, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| 9c18eb92c8e4b92455b2e3d041c4fdb04e611e4b82d10af5d1aa64815c71fb3d | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| e959c626c7acc9851d64595c6e1b3698e052d1437c1fed6931fd29e906c1a600 | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| 9db672e47b12fcb4592dcf67cf0b77f61d740d112935f4d6af2e24e89fe1eeae | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| c806ea6bfb8fe4f7c39b76906448aa27c935b6a228e248bedb56ba7db1ef3285 | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| 616e0b62b5abc55b853dc29a9bd9f5fedf38ad6c94c2adbcb882dc2b8c1b6db9 | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| 7cc54971e1cdd2d8ed0e9ab0bdd24f3689966fcdbf61d741eb39abf32867810c | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| 0107c31af47bbead6e8b6908aa94d6539ff4c6e328390badbac147c93dc05efd | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| 294b1f32277b21fd4d5a2569d3a852a202eadc6fc87e799c2eadccb584ea49a5 | T1505, T1071, T1552, T1132, T1059, T1005, T1505.003, T1071.001, T1552.001, T1132.001 | AMiner |
| ed217048b6180ef43b7ab20bd919ed0894e6b2817311c689d801f4cebda7be82 | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| 972a815eb15f7a00aeb744d8af00b3d5e71d20e4a0f17d84fa6295c40d4f48b2 | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| 9c068ec63d7987e7691d10656eb20d96af02e8b046248f73913bc0d41ed397e2 | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| e8f46adf745181c98ee8393908cb5470526f4efe3e024cb442f87471fa53d9c6 | T1505, T1071, T1016, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| de29e4ef04f8a4c864a5907df9e7d07499256a98546249c01e7751431985f1ee | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| 9eb86ad1f5e47dbd182783e6396305e56f4e42c03ee1685bbe189590532ddd69 | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| 4a51a6aa94dc2e12e90c4c5e09004063e4d32ab3a7213956dab9637dcbe68b6a | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| b0159158f171db9c7fd37f5c19de035f9cfe311bee77e81952dd1293e611a07d | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| 713fab4fc36e59c87950308110a8f6b8cf0715bc3dee725d172bedd2576f9277 | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| 716b29c6dc8c9ea422bdaa71e1ac5d7758850a883c886add6718506a869e925a | T1505, T1071, T1105, T1132, T1059, T1505.003, T1071.001, T1132.001 | AMiner |
| 1dc49fb48d23adf5f89c296896a94fa403b61120a286415590fece78bb2a06db | T1505, T1071, T1110, T1132, T1059, T1505.003, T1071.001, T1110.002, T1132.001, T1059.004 | AMiner |
| 96a30959e6ab987aead07c859f143a4f86961196894f453745ed71a314d2de7c | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| eefd26838e6a1e4f42048692eabd6d147c85b8cdea5f83afee29ec8d73a0cd57 | T1505, T1071, T1213, T1132, T1059, T1087, T1555, T1505.003, T1071.001, T1213.006, T1132.001 | AMiner |
| 2a446f599bdd3f4ed5afaae6f7e52f4c6384764babfe4222d633802a87d9052a | T1071, T1071.001 | Suricata |
| f181a79ce1f03cc074d1e28d9d3de8999fbd490571ff6fa4ee6879396f7a7503 | T1071, T1071.004 | Suricata |
| 9e844487c58bc9e43ba8df357fd1e4f327546703524b16dffe5dcaea466dd269 | T1071, T1071.004 | Suricata |
| 6724f0c078d2147a4a4b3243febb58934fa750da8b6b83629da4875924e72fd4 | T1071, T1071.004 | Suricata |
| 12fe1e1676bc876a231692ce2a17df13e1191d4ec9c1b6310b2f73d3d9e54b23 | T1071, T1071.004 | Suricata |
| 0f0fe45c599356382fb3c053af43ddd00eb191f03f9e66de80dd916edf37c7f4 | T1071 | Suricata |
| 0685c8498935190029870b6b6de7bdee378ad0b23057170dca606f8803b8cecb | T1071, T1071.001 | Suricata |
| 588fb0d430487b89f6b67cafd4f21a109ffe04c87f77c0cc33dcd10d6b93a100 | T1071, T1071.004 | Suricata |
| 09d5b1fdfcfac4cb992faf82b349bea02c0a6e8428e08e13e4165d9fc05114ef | T1071, T1071.004 | AMiner |
| bc441ccd0ca3aae8346c53a35ee9077ede4fce865a3f5397397a8d931a6da2d8 | T1018 | AMiner |
| 9b83a950b66ecef099f3c7dd5fcc068b0867f3ef9c03c66426c4e6e456e082db | T1048, T1030, T1020, T1048.003 | AMiner |
| cf0f77de36f5a1af5286b533ddbadbd9910da3a9f65f92b8f02f2db93be80250 | T1048, T1030, T1020, T1048.003 | AMiner |
| 624809118f0256a195a8f9f62383d306cfce706e9c1aca799b7a96369072a1aa | T1071, T1071.004 | AMiner |
| d36673ca4658c60726b60a2891d0d110216b39db74089ddfd5848ae5d69e973e | T1018 | AMiner |
| f9e2ea57567faf7d561f90d7333b0062b313e3f7cb40c332a0a4b241332943a1 | T1046, T1590, T1590.002 | AMiner |
| 164b1e9f9bb0e7bca5dbb693e14ab8cc384210f8e8c44175167371f57b955e30 | T1046, T1590, T1590.002 | AMiner |
| 2d53a1cedfdfb270255f58a4385b62f6863df8c43bcb51c9928e7ae2e14ad0e4 | T1071 | Wazuh |
| 1a97918a0b45175d07c45ab46a92d690b78ac5cc1358c9bb2fa78811e475eac2 | T1071 | Wazuh |
| 5344ccbe02518702a39f80a19cb19af1795375ba79da75fb0955b923a1c7a85d | T1105, T1071, T1071.001 | Wazuh |
| 20140509a1dedd9f9f7e3385a687cfe649219e255ad8b1a60ff4f5c086079b54 | T1071, T1071.001 | Wazuh |
| 925a40af0b9d3f5d8ed732f1e49b2e78987ff4192e0d53fb52690a5b6bfd1c8c | T1071 | Wazuh |
| a13177625209a889bcc520da3fa53b89b0a621b4de9b8409c537287b975ab259 | T1105, T1071, T1071.001 | Wazuh |
| a46076b7fc41d7cd71da9660b4b60f02bb2d15ed992feff5d8e778754dd37968 | T1071, T1071.001 | Wazuh |
| 797f6465c1442b17a290fc9610eefe807043310b942a7ad32e490e21a832b413 | T1071 | Wazuh |
| d0b21f2521737fe916580ecef6e8c9ace77ab44f6bed990e2f6186c6b82cb9f2 | T1046 | Suricata |
| 3a24b127cf6c5aeb3fb7cf9c1df331c41a106288559cef1befd421b85fa61c39 | T1071, T1071.001 | Suricata |
| 95e03ce7559693624487fad10135a706ab1fca4f8c50bbaebc8f0b77aad167d1 | T1071, T1071.001 | Suricata |
| 44bdb53609de641a5e0c9331897a6a0bfea50fbf914604efe25831992fc41a6f | T1071, T1071.001 | Suricata |
| a78795eba5f245cecf0ebc1bb2473d1732e01cf4e6452b34fc5f52eeefce1828 | T1071, T1071.001 | Suricata |
| 4ebf3ac3cb40ae9ed5b1f410fa1284b187c3b4b2f6ded9a0d6f46b4bf99534d2 | T1071, T1071.004 | Suricata |
| 073832b12732e1faa36f1d442633b923ade87615aec4611a4db04cd0e1fa2948 | T1071 | Suricata |
| 5724374143391fbf760a8819f83440e6f09ce894ca7117a0c8839d5f06085611 | T1071 | Suricata |
| f10e82324604d4d9f2b4e677a4d198b9b90de391bf67cb3a039895c9df661a88 | T1046, T1595 | Suricata |
| 07ef4f8a9b2d4903ba2f563ee4b9ba8d5dba478fa82470f77af9071accc0b553 | T1071 | Suricata |
| 967d0d913926303005c2e60e21c4326e127f102eef5f68f45b9db6e192fdc927 | T1071, T1071.004 | Suricata |
| f9377b0e5a164b25b0db02bfe496b9a449807f5d6bf0a7daa87ffd7b91d5b7d3 | T1071, T1071.004 | Suricata |
| f9433db77a68d6c62f1a5ff9e955df60e16bcac6bb494dbd4728d182b81a83ee | T1071, T1071.004 | Suricata |
| 59c5075043329962237599c7871bef96040ca59fa36a5c9205c49d9ae63f5e07 | T1071 | Suricata |
| aecc5c0d29e8130e1067e281f9d60f182df05140db9e451d6ae78b7f3f5a798b | T1071, T1071.001 | AMiner |
| 698cb974d69aad05f8d69483cabffd635c4610a697a12a5aac18beb4adc04373 | T1071, T1071.001 | AMiner |
| 42734f9c55595e478e0522debf815f2362e9765c92aa29e3f2cbd4e7cfa10cc3 | T1505, T1071, T1059, T1132, T1095, T1505.003, T1071.001, T1059.004, T1132.001 | AMiner |
| 5af30e2644960caad52a08656d9435102e62b4c8ec2518e8a8034c75124a8c49 | T1071, T1071.004 | AMiner |
| b9fe64ce58fc0abd9f38dbe71c9858570adaf61e083f9208aef02309fd9e8007 | T1071, T1071.001 | AMiner |
| 3430ed9affefcc43d47d769e630127434cb9f63a843991b185a55a0459d8b272 | T1505, T1071, T1059, T1132, T1095, T1505.003, T1071.001, T1059.004, T1132.001 | AMiner |
| 7af3e247543d790df5d3e4c0aee2518fc15548017f95b505c64d888686d0ee98 | T1071, T1071.004 | AMiner |
| ffb8d6926356f81634e3337188980bae9a0aab9bc8d9e8ec9dd114472996acb8 | T1018, T1071, T1071.004 | AMiner |
| e1df2d972e9bde7358c7e26e91d079fdab34ceef8b5dd6a9f921e44cfe460146 | T1105 | Wazuh |
| dbfe7039c4fab8b5a778e7ae3fb918009bb75146c81f3f09cf372306c73f35ca | T1046, T1595 | Wazuh |
| e13498d150845d6e6ffb7472ba2ee70f2747aa86b2c5e1eed95a788af9b1ec2d | T1046, T1595 | Wazuh |
| ed8f16411f62434f39ef1145f84059b49b8302081960b867e38f32f132ceb4ad | T1046, T1595, T1590 | Wazuh |
| 40a5206732a2561698f9b4c79bde215ee516e688c1bc8760b7a3c254352cfd53 | T1046, T1595 | Wazuh |
| 8392a467e0d505df4d299a8503aed2bbd8603e50f7d39fa94732f05f1f8ca731 | T1046, T1595, T1590 | Wazuh |
| 67584034d188f3b3919a4b05600087a9a372423d46dfdf4cf7ad5f3ed9ac08ea | T1046, T1595 | Wazuh |
| e8a0f90edb8cdab238e7df7118c439099be631be92eabddd8d09f928ecd64dc2 | T1046, T1595 | Wazuh |
| 093a8d5ff7e4b31c3688f3f59ddf0258c034d4ca3a9e436df097cb15cfdb2e78 | T1071 | Suricata |
| ac5b234c65d24352fb93904a9ac635d72ee2e4eff3fccb80fb36817dddd3bc7f | T1071 | Suricata |
| bb8868f0af8305971d8dfa50d1c8b8e993283799767ce34c16619f19a7431360 | T1071 | Suricata |
| ae80a85b6c61f467dfe80f0e632441dd0b60158c5ddb4b1ceb9b607adff3b2da | T1071 | Suricata |
| 75a05850bb517f7f3e27e7ac928c6a9d6346e6810d2c9999a294c88b338f8bb1 | T1071 | Suricata |
| 302e11e4dfe43ec4319b88fd517645eab5f36a7f7f324f21a2e18cf1b71137ce | T1071 | Suricata |
| d49aed7d3d4962ffa4ae7ccb2da091792dd41723bc19c8509b2c49b05a365b8d | T1078, T1078.003 | AMiner |
| e09bd1318dc958b4ea8b72a3b42fed0f2c88ca828d3d49cd99f5e98e1169e645 | T1048, T1030, T1020, T1048.003 | AMiner |
| 06dc312fe8c0dfd7ad76146ad7c52de40f6c2218e26ec08682e6bed0eac7dac8 | — | AMiner |
| 04248b161ec8e7175470abef69b18e998fb5f59f8fef8b29eaed48805c7ac055 | T1548, T1083, T1548.003 | AMiner |
| 00031e581fb3015423179dc14424d922976741293c945ffc43324fda64669a5b | T1595, T1595.003 | AMiner |
| 9630a218d8a43c04d9cc7d19ddd2d80d5ab145e2217215772f32801ff2bdf338 | T1505, T1071, T1132, T1059, T1095, T1505.003, T1071.001, T1132.001, T1059.004 | AMiner |
| 7b9ad29c51f2e1ae8e9c5c2b1672953f6c6cee46a7db2371e75082f26ed0250e | T1078, T1078.003 | AMiner |
| a29866b9cd8e5e5dad6ccdf4cf61a8a8787e9a167cb2c036a9b6ea16c8c92b48 | T1048, T1030, T1020, T1048.003 | AMiner |
| 02047179331f8f4f1d893471986ba1ffe5e6f684e814b21eccff7d1f5d06f094 | — | AMiner |
| 227a7b7decff83b1247b247166d7d9f9d1637065fa0124c6411423cc53210e19 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| 00134e3b3a6e09c6231dd06ebe797c731f57bd2d7c3b7d2edb0fd97082763051 | T1595, T1595.003 | AMiner |
| 3af3f4b2f8af4bd72cb4625850cb71264481c3ef303f7e0761efacd2633f7217 | — | AMiner |
| 109fcdcf786e59c5cfa870448c813e10bab76c80eec5193746f58c715667338c | T1078, T1078.003 | AMiner |
| 0ca4c64844a632820f6dc2382be7e802f7f048431a60f435560872705a1e8170 | T1048, T1030, T1020, T1048.003 | AMiner |
| 0c30ff988822a96e3ab9815acf01d31b17cba68b82c4842e6e83fc728d19af39 | — | AMiner |
| 647400828d4c010ea8ec3a0148eed447a40fbf4b0a9ff7f81a4558de03db7deb | T1548, T1083, T1548.003 | AMiner |
| 19c1b59907f1ed0cee1bd1d9010d3fdd39d7829f3aa7d4290aaf8856983857a3 | T1595, T1595.003 | AMiner |
| 0424cc90ca98d3eb0ebe2818481c4aaf8a7581037bb71fbfecd636f0fb157341 | T1046, T1595 | AMiner |
| 0bb59794e06aaf0d720c893f6976106e330eba1e2c434a6902df28cb35b896f1 | T1078, T1078.003 | AMiner |
| 5e33de908785b5687b87b35f12a7689823fa81481d1dc59de7718b498ea9bc12 | T1048, T1030, T1020, T1048.003 | AMiner |
| 83016573de23c648966b6d901d578c119146f0be6ac1253a5ef6e8490ae7bca8 | — | AMiner |
| 14e17d7b47a605b1895a6b085273ef9cedd1b74677afb34e792049dc1a53b534 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| 0b0ae4c27564b10ac6c8d2fa7f8ba25f823eefb71e96565aebf538aa215474e8 | T1595, T1595.003 | AMiner |
| 02fdcf3f61dc6d82ac96a31644b189b41fa4acbd08c3f21b78a92a3e6dfff60f | T1046, T1595 | AMiner |
| 280cb82e99694630e23dd4c4834f37815e7789cbf8b2512975ce5b1d99741484 | T1078, T1078.003 | AMiner |
| 5614fdb00ba8b19319e1aa8fa85c936704e3b2ef499591967a64e1f9cb397ff2 | T1048, T1030, T1020, T1048.003 | AMiner |
| 061b5bb17ac1d4ff2f1b2ab20fcfe2035286a47c930ba5b08755c564f1a566b0 | — | AMiner |
| adafc90bed3f6cc4461f3d0eb4afc7cc3e843c52e3619cd1588db905448f6f24 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| 05ba40c5a24fc75542bd3e106c2a6057ff9a75c44d0546349357279ef818a858 | T1595, T1595.003 | AMiner |
| 6e073923243c362a54e97067af1639bc6228226cf755afb438598d42f108d5c6 | T1505, T1071, T1132, T1059, T1095, T1505.003, T1071.001, T1132.001, T1059.004 | AMiner |
| 610fd4f9f14d67f84a986af377287ae7ebf5ee6d36a5f3e277f24f3b2c3966ab | T1078, T1078.003 | AMiner |
| c5f79e035ca0691a7d120dc471f3c2db371051938f008c87fb7016fb80bf9156 | T1048, T1030, T1020, T1048.003 | AMiner |
| 082da318c02d087c2882e546978cdccdea34054211dc0a57f0080a0dfe3e7418 | — | AMiner |
| 82f4b1ebb7997f4fb5a59196fffe6f522f09f311937330c21a0038beb0e472a1 | T1548, T1087, T1548.003, T1087.001 | AMiner |
| 01f5bb113620f58b618c6abd3f130317edbec57f6aa479b93b144940c9be5efe | T1595, T1595.003 | AMiner |
| 031b8d095d43d1e7ed5de8d7d61661035b3372039a3d6ff643e09d015769af08 | T1046, T1595 | AMiner |
| 7848e4477b4a744bf87bb1611f1195f0516c14f9aa674a9c22fb114c6dbd2482 | T1078, T1078.003 | AMiner |
| 4a14df1fdbb415770b374827696e233c07c5b60bbf3b7fc03a9c69b75d211d0d | T1048, T1030, T1020, T1048.003 | AMiner |
| 079ec754e81fe98f088378c2828b42f20722379e62e9d5c1be9dc2a591454002 | — | AMiner |
| 302e3ff397b14f0812423950a2b9f70fbdcc94a3b0f71ac6a5ac20c9871dc397 | T1548, T1083, T1548.003 | AMiner |
| 0003eca76a867893edafa38ad0a8182797dabf0eca55d4b5259f8dad5b423e91 | T1595, T1595.003 | AMiner |
| 0100d21c178c33028c105b28be8614e231a0f78eea5af5dd45b0f268ecf55c09 | T1595, T1595.003 | AMiner |
| 0c402c3d1c14e9d791d987eff0a3da97f49bfa0e4df8bb7dc05fd247a9f8776a | T1078, T1078.003 | AMiner |
| 7948f47b1a7c6b9f97b3559b0e89d02e87fac40a101e50613f7cafef5f01a46d | T1020, T1048, T1048.003 | AMiner |
| 468fcbea054b86d30a2bdb86c7dd5f1807ef2dceab340735d14e214d5e4a1a0b | — | AMiner |
| 0fcfa7b246cb154ef7a749a0ca818c7bbbd640b8aaaed74cea88dd09f09e7e0e | T1548, T1078, T1548.003, T1078.003 | AMiner |
| 000337ef1b5a9661811558c7fe496255de813fc11dfa3d513332d71bb95871ca | T1595, T1595.003 | AMiner |
| 0fa2924ef7eab7f5a202e7c88244ea29377bac8d0e6866feb31d1e1a02d87eb7 | T1505, T1071, T1132, T1059, T1095, T1505.003, T1071.001, T1132.001, T1059.004 | AMiner |
| b8541acb2305cfc97d6124f7353c2a656b4c811658f3599469bee4aaa1af22d4 | T1078, T1078.003 | AMiner |
| eda6c068484cd783c8a4ac8f9b66519c2c3a1279077cd0d603000dd12eedb11b | T1048, T1030, T1020, T1048.003 | AMiner |
| 064fb6869b9956c3697a399bc9913863ed48d85a7dde51456154e0bc7a75956c | — | AMiner |
| 3c4f9cff2c00cc09d658098f4b24e3ee663b55c235dd4693fdfd6827eea0dba6 | T1548, T1083, T1548.003 | AMiner |
| 00194f70bf4f783cdcc4e433873aba9f7b1265b03f2470e040b536ec5cd1b6de | T1595, T1595.003 | AMiner |
| 36099ad48fcb7c8db0b71e3fde740f8968071da5d5e457d7bdaa4fe4f7595be1 | T1071, T1071.004 | AMiner |
| 021d307ca259ab9ab52f6bf04e008e1d74b7241e24de31dafc31301e3083feb1 | T1078, T1078.003 | AMiner |
| 809a520d5c26f3c186764846a38644dcf02cdd1f0826c40cf4810b58272c77f9 | T1020, T1048, T1048.003 | AMiner |
| 0177c306ac516f2804810eebc4cf138bb979becf083144db5da4536623d1fa6b | — | AMiner |
| 0999c7b787c6e5eb67105be34050e6417af946c0c7227d8419a499d2a8479ffb | T1548, T1083, T1548.003 | AMiner |
| 0005b78910c50004e620804cf47184a589fa7df7eab2d7123d5e7a1534f3c6e4 | T1595, T1595.003 | AMiner |
| 1ccac80d37e4773a7e9405c4f613b2e3950e0ad668da7cb858ab388a2bcdaae5 | T1505, T1071, T1132, T1059, T1095, T1505.003, T1071.001, T1132.001, T1059.004 | AMiner |
| c7d4a8ff6f20a7f89031861ab23ee68bc15d9b49c8b7b40cef78e63cb28fecd4 | T1078, T1078.003 | AMiner |
| 7215d8e9bf715315bc863180ff0e00167b0af342fa81a3b524e0cda5c671f71a | T1048, T1030, T1020, T1048.003 | AMiner |
| 1eb1499bd04d708be32136cac3d368b1b2f441650b32c63ced0494990e861028 | — | AMiner |
| db3137dc315236f90273142a41cbc448a2ef3ca45edcdde5ad05b9b0ef837fc3 | T1548, T1083, T1548.003 | AMiner |
| 0198f45a6860f8b70df5d0d98e0a0919ed23c39400b5229d53d6314828782382 | T1595, T1592, T1595.003, T1592.002 | AMiner |
| 0598053e7a131d92fa8fd33ecafca7ff7fe1c8d845c57054ba913ff7964ffd01 | T1046, T1595 | AMiner |
| 4cccba86c8b7e0a60684c25cd9540b4ac6eb90533ec71bec1a3cefaf81d3de97 | T1078, T1078.003 | AMiner |
| 087b2391ea4bb553faffe637157e0e7b79c113a5c47c7ea140f8a9d898b9cbdb | T1048, T1030, T1020, T1048.003 | AMiner |
| 0b0d0c0bad83af9542eb65c8add8a5341de4c599dec8747a7da83a07e43e5a70 | — | AMiner |
| 3bfa1780155ef344ee57ecc6180fac53aa1e16efe0891ed61822ff9c7d9ae8aa | T1548, T1087, T1548.003, T1087.001 | AMiner |
| 2a85ac0d0b832dc616fae4cb8af02869cc73631d815e852e20985917a80ea518 | T1595, T1595.003 | AMiner |
| 6ae8da98e6e717dad5e7659f7643df204666278f9a4c78087a2cb597fb041d67 | T1071, T1071.004 | AMiner |
| 6de022a8b68b77e6b6865ae377fcf976d0a6fef36eaa20f05f778c95ab0a277a | T1078, T1078.003 | AMiner |
| 2dda87f95577cab9fc4f94896f0f341aea66085d68b17f2e79eb530912ae8294 | T1048, T1030, T1020, T1048.003 | AMiner |
| 0bdaefbf1cbc9c463cf488ac2150fee542c3f0170b98452298768a5c35e88058 | — | AMiner |
| 310d7266368c2a3eee9ec5906fa66112b533f902884d1cc67d9f6ac0236a8db4 | T1548, T1083, T1548.003 | AMiner |
| 048a1a1584823c3dd2800bcf8b534953f391634712081bd72258cb7e58d17a31 | T1595, T1592, T1595.003, T1592.002 | AMiner |
| d2fa94949ba01cd5127cdd421d2acac94fe6b422cce289f8ffa4b7c7804f0f55 | T1046, T1595, T1592, T1592.002 | AMiner |
| 439a2fba67321f75d63d52fa61797519214c7cc57f5c1f0c79c39ae8aac32e6a | T1078, T1078.003 | AMiner |
| 7491da0a24eda53adbb7e04ef59a46671ec2521340c62fabea386ce7bbffcf64 | T1048, T1030, T1020, T1048.003 | AMiner |
| 07bc766926461cba53732ae34e4f616f017a7457b4bbd3a9f964de4a43bf9dee | — | AMiner |
| 83741b95b1bb27df65e7959bfa7605b949edf2bb216ece3d552ced5c4a4646e3 | T1548, T1003, T1548.003, T1003.008 | AMiner |
| 05968e7c17cf7a235a26f42edca03cff7bf06390adbe261545cfd8dabd40f1e4 | T1595, T1592, T1595.003, T1592.002 | AMiner |
| a6bcfaf93c4d3ce883effc8d143d41aeba5b42396bc605c0cd1a59e6bd1c0edf | T1071, T1071.004 | AMiner |
| 08e6d759da26006075f828f7b396b05fb81715feeb06c9fe68e09bc648fa4c49 | T1078, T1078.003 | AMiner |
| 1b72b2c474f2065ada14e98987dd82c268462d57f59a979081c2d0aee16c7233 | T1048, T1030, T1020, T1048.003 | AMiner |
| 022964cc5403d32253782d41fab2397466c589786c7edb5f2a1023213dcfb875 | — | AMiner |
| 004acc32a39056bea679f12ba83d3201f9018bc60d91badf98937b1ddf5cece4 | T1595, T1595.003 | AMiner |
| 07b0ec0c19d3f087e178619644223d41c8eaf6e89a9ca856ea7d7263f0aaf3d6 | T1505, T1071, T1132, T1059, T1095, T1505.003, T1071.001, T1132.001, T1059.004 | AMiner |
| 326df17e2ad76b0b4b43fcf41b56a353574d9434ab3234b32da286e1c9ccb23e | T1078, T1078.003 | AMiner |
| 5148631ee7921c40a22c9944589d8c2bfa1bfaa6d2dccde61a585147ca987303 | T1048, T1030, T1020, T1048.003 | AMiner |
| 06ee7f7c154742fb7e0985eba51b40484a29b262d5b9ea54004c5e5565f18482 | — | AMiner |
| 0001f675f6bd7079fc07b2977f555d324088807b5d760e4731cdcff0d1adbef3 | T1048, T1030, T1020, T1048.003 | Suricata |
| 409029e1304087c5e377ade744d5cbe1b8598e18e5d9e884aaf0da6853868bb9 | T1071, T1071.004 | Suricata |
| 02328edce1cc5ce01ab4674e3787ebb9f2f78071a0969f9fdd8513034c3d39eb | T1046, T1595 | Suricata |
| 08ccd909a3a85560724c5c9523fbbda55a50be2e31b920ef8ede92b3d001050d | T1071 | Suricata |
| 0001e2c476a4a0f06cc781fe1e6dcdfaf23494ee385b486356beb6a62716a36b | T1048, T1030, T1020, T1048.003 | Suricata |
| 99e3640e41f6297f6a66cba818779fafd99e1faad16eb38fa9f918ab711ffb2f | T1071, T1071.004 | Suricata |
| 2bd2ef548495008f9e74428ba711d897354b9d683026c6458fa5f09a49dfe552 | T1046, T1595, T1592, T1592.002 | Suricata |
| 01a129ddeb3bcbc23e15b1cf1fc2d660f3393ef8be00fa380fba952361c9f198 | T1071, T1071.004 | Suricata |
| 0004044ea9dd0e59975fca1b22552a16a1e1f949bf55772bc5d3c282651937c2 | T1048, T1030, T1020, T1048.003 | Suricata |
| 3ba0c3c36ff3ccb2d1c951d65a8438679113e0638a154c7ee77c9aa211667648 | T1071, T1071.004 | Suricata |
| 0308608c01c26ee700c86e00169f0a593427b8c8113f6bcf2117686a2df6e9ca | T1046, T1595, T1592, T1592.002 | Suricata |
| 00f39b29b2f00114eb559467cfbff78ed1142bc08d099e97d45663ac68d82f5d | T1071 | Suricata |
| 000602ab1a6e0a3161a2eaaa172a77470f2f4e4cbf768f90d3f6d51710eb794c | T1048, T1030, T1020, T1048.003 | Suricata |
| 0061bb4f96643e624224455d5b9bc047fa1c92592583a98d9785f1830bb5813c | T1071, T1071.004 | Suricata |
| 0c0025aa207cacb185638eb9e9cc5f119d59f1e4c9419167702c926d5bb1df1b | T1046, T1595, T1592, T1592.002 | Suricata |
| a9db70301834a684d86e3ff8a280083a6ba1299aeb336c0c36dbf279fb22828c | T1071, T1071.004 | Suricata |
| 0005e214d024a672e28e7236e0dabcf5460ee191da8296d6792459c57b46391c | T1048, T1030, T1020, T1048.003 | Suricata |
| 03f1cba0648657ea4ddba00e1f64e15187e8f914652ab1bb51646c1e4966ec7b | T1071, T1071.004 | Suricata |
| 01dfb156b784ebd7820c7dc883d5da061513b6556f5fe77de4cd901795f94738 | T1046, T1595, T1592, T1592.002 | Suricata |
| 015058c7bddd85e3eb026def7fb38884ec983bde169c2f949fb3f1d7dc660d25 | T1071 | Suricata |
| 0008e6c5cbdc8446bfeeaa24540ab9a0cb0778c765e0b842d38b554e47a87b51 | T1048, T1030, T1020, T1048.003 | Suricata |
| 3ff610e392f5ce489a0f3230d05323656179121f62c8bc427d3a9bd281604e0f | T1071, T1071.004 | Suricata |
| 0750379d1201674a01fc74adf2540a97c83d80f443c8cf1d306c2b54712b1b58 | T1046, T1595, T1592, T1592.002 | Suricata |
| 409b6f05cb379e16bb42aefa83e92c416a5704f275f97592d55b10c936e29707 | T1071, T1071.001 | Suricata |
| 0006351f60576cf64ae743beaa79e228e736eb4fd30cf19cdbf2ab3c0fc44728 | T1048, T1030, T1020, T1048.003 | Suricata |
| 1193ada65567a1992c1af2bc6a557febc9509921ded793bcf8a19b55fbfc9eda | T1071, T1071.004 | Suricata |
| 0828511c31df64c3b2a81bd928df9d0a9aa9da16f94c9e79e9aa1f22a258f95f | T1046, T1595, T1592, T1592.002 | Suricata |
| 04b532603700a42c1fc40d16f818efa9f402efccc1ad08121cf190aa531d8795 | T1071, T1071.004 | Suricata |
| 000a0ecabe9db2e78f272bc68fb6220f91226932322c366de702bdc129754193 | T1048, T1030, T1020, T1048.003 | Suricata |
| 02c4b5cd18a868205b80e5de6e8f9e42ed0c47cbec6990d7dfd3aea88944cfa3 | T1071, T1071.004 | Suricata |
| a8e753b988219cfcde3584b11ad263e44bc82b5e5f686ff1f27f2fb3deab76a4 | T1046, T1595, T1590 | Suricata |
| 1f3035749d0debfe4765b553a94158236dd4f7bd5f21167aa78d2bc4c21b7e60 | T1071, T1071.001 | Suricata |
| 0007fbd80aebd0aa937daa36fc46e4b7eed27de643bee6145a3320f0d32f832e | T1048, T1030, T1020, T1048.003 | Suricata |
| 5780cf835f8cb99f49c3ccee70f7a54e3436029bfa6ec2f46928bc62d0f94e5a | T1071, T1071.004 | Suricata |
| cdb7d9cd1594486b9ba67fb27ffb6f11601a5108ff67aaa27a1b96500ff4bf29 | T1046, T1595, T1590 | Suricata |
| 00502f56e9d141926a792e10ef5fba577217196b8dbe0ee05205b41735f537ef | T1071 | Suricata |
| 000a7a3fa747d494f37ad744f35650785e99e3552397f57fc008edaf76b306d3 | T1048, T1030, T1020, T1048.003 | Suricata |
| 0344b92261c75e5cd7c8539cff66ab40776d9315db5941c52f697d248f2f294d | T1071, T1071.004 | Suricata |
| e41a8b98d0b35f9d16eafc5f5be9b1ef53887ee2f318d4d7916aa11e41fd780a | T1046, T1595 | Suricata |
| 00fecfb8a08b0b80f8b0f62bdf41293b599847535626539903c940b6bffb8f57 | T1071 | Suricata |
| 000837018a8c2a49804ca32ad224f1e68af65ea09b98275c5cefc7e51e8b1270 | T1048, T1030, T1020, T1048.003 | Suricata |
| 2a0370a8dcd6d0ce4b50860ef4da8559451cdff928af4cb570bfeb46ea50a759 | T1071, T1071.004 | Suricata |
| b6231fc16e844535d5183792ae2c4f9a455c14dab69fe076d1508969134875c5 | T1046, T1595, T1590 | Suricata |
| 0941b8fe244f9f2c9d208cadeb001b54162250a18f0c53e13ba9fecbf70df5b2 | T1046, T1595 | Suricata |
| 000df4e1f28cf9128484f46ffea40dbbd7962655a5088ce5a9f6e0f304b1698e | T1048, T1030, T1020, T1048.003 | Suricata |
| 011b1b63af86d948eb4e1ca85c9554cb666a791dc29da8fd28dee33e69f4fde4 | T1071, T1071.004 | Suricata |
| 7d451d0d47b3cbe679235e780ede179d6f3d70fb436b1ac2859db62c97146946 | T1046, T1595, T1590 | Suricata |
| 216596041ec67c9cccbe1a6b01c56ae48d126343331266f209ba970fc62088c4 | T1071, T1071.001 | Suricata |
| 000b72529775eaa39e7a02c48cda2fdfbed6380e8ae7590d8ceaffb672346032 | T1048, T1030, T1020, T1048.003 | Suricata |
| 157c3e3731b02802f133d1305a3f830d9b9ab3ab4257b20032fe05e634ccbbff | T1071, T1071.004 | Suricata |
| 41b6f7fbd1fc4e573bc9ade51e6f8fc9d209bd21d961ff6e6f09e39c85b7f484 | T1046, T1595 | Suricata |
| 018864655a47aff74819bc764c5b3e519a576a2b4cfaad141108902db9a394b6 | T1071 | Suricata |
| 000e59c1555dcb3c49ab2469e2adb14825cefead2564e0a86da48ac1b89ebb47 | T1048, T1030, T1020, T1048.003 | Suricata |
| 1a6244eedc10914817f004ebcab7600ea96b9481c7270275128ec4189a433f2f | T1071, T1071.004 | Suricata |
| 8e067ef262d70e26755686a6282a107877b9c09bcc37d9c92917c5870c724e3e | T1046, T1595 | Suricata |
| 0428886da1c657376fdd31cc6337a6c3a07e490b8e5e703cf5d57cb311b9b9f9 | T1071 | Suricata |
| 000d66a431925be1a9b9921b06d5f63e9ffbef7db8abe4ac1ba091e8dfe2b5f6 | T1048, T1030, T1020, T1048.003 | Suricata |
| 067e21693176792a04f6b35913e2f2a31d5c8ebad164429f96e7ed429db63729 | T1071, T1071.004 | Suricata |
| 9f56b960022b175e3727e523e08fa32c3ba7491de88865be5781951943a4aad3 | T1046, T1595, T1590 | Suricata |
| 3451cbdbfee8644642115fa01085590d5293edb8f0e37068bb0a78342a61188a | T1071, T1071.001 | Suricata |
| 0011a836f0e7e2335d166a95753a9f7c9fb41c5bef57f8015cb66475530aa5f1 | T1048, T1030, T1020, T1048.003 | Suricata |
| 26e31876d3c4344c4a559a51185086e6e9e30178caa1b804d60cb37762dd0c7d | T1071, T1071.004 | Suricata |
| 12789461223289acf5a15a258301b46e1ed30d95e3ce88784fae9a73d41ce619 | T1046, T1595, T1590 | Suricata |
| 001f4f168452252414929fb6ae5370698f31a29ce6c5b6bbc5e5f619e2a24911 | T1071 | Suricata |
| 000da1c862497590a65123cf25a7ae1923cfb4c186e95175516be95cb4680853 | T1048, T1030, T1020, T1048.003 | Suricata |
| 2fd2143c48460237343321b6f40a8d6f140ae7123dd29b4cd46e7903b1f938fc | T1071, T1071.004 | Suricata |
| 0dec884dbe7f8a082a30a9aa19d9c62f930c6726e7201d6bfd0b473a16c4ae08 | T1046, T1595, T1590 | Suricata |
| 08dd515b8b7747b9118bb9a9dbde7508b9f4ca32dc124027db7b98abc5f33037 | T1071 | Suricata |
| 0015ce64d8ec5ad5483872ee2ccad6e5041d051400c21bdd38bd6d2ce755301d | T1048, T1030, T1020, T1048.003 | Suricata |
| 79cdab0aedab52956e6f7ecdabcd41f5f165b6caebc710021a913e093aa6dc08 | T1071 | Suricata |
| d7d625b94ff7778536bec8f28a97b5d4914c131ad2421ad5c02e543f0492bf9c | T1046, T1595, T1590 | Suricata |
| 1b29448af38a12eedff560884d31dc546082d7c7d6823791f54accb8a53db7a2 | T1046, T1595 | Suricata |
| 000e3f58ca85565f719e757ba1b3450a210d1ea8ba02aac01c7e850dbf05f22b | T1048, T1030, T1020, T1048.003 | Suricata |
| 010cc9438eb3b883998bf073e5d83a479c8dc8b581d9d7421f756579675f222d | T1071, T1071.001 | Suricata |
| fa3d72d2d4ebb609c243e5051f7aa17debc0a8f7884d0b7f4098750f75cbf5a2 | T1046, T1595, T1590 | Suricata |
| 017e5df24b663f0565e4d06671df02e8a7cd513594302bdd2fd07c9cf57aa7c6 | T1071 | Suricata |
| 0017fd4e2b030e54793fa2d739a8bc3726fda14397798502835058ba3055747b | T1048, T1030, T1020, T1048.003 | Suricata |
| 03c6fb93a461d6df9a05aa8e37c7a7a18e184b71285973e61626120c498504ef | T1071 | Suricata |
| 2e5432b68118050f786c3faa945034fe897bbe25973b6d686109bba2ce39cece | T1046, T1595, T1590 | Suricata |
| 00f87c9e78c0f7f9add40c2ef2e9f20174e829d0d7fc77decbe1cfb7b2786df4 | T1071 | Suricata |
| 000f2506c6234c2ae5c45b3a8cb6d67cf8c7306fa454bc2de4ca62b24efa2178 | T1048, T1030, T1020, T1048.003 | Suricata |
| 046ebf72219c00ba82ae8ea247a64f0144ada0221ded63b59e6be9ba1040e677 | T1071, T1071.004 | Suricata |
| 2ccbc67fc06abdd3e640b406a7b7ffa1628825d60d3f20876b04adb4f154f1bb | T1046, T1595, T1590 | Suricata |
| 04ff80f10ca6f9b095c0d7d2c04cef8e3dd716e2a77f9afa98383aff8f6e7e3d | T1071 | Suricata |
| 001c00d39a1301888a329119b79b213b3bfe022e4c9972034ce90ab25b147f29 | T1048, T1030, T1020, T1048.003 | Suricata |
| 0806c4853b0546580e9d38dbbbfb5b321061e36a618f003811252b1765fe3da4 | T1071, T1071.004 | Suricata |
| 3f0534aeb4c90a867a24816252d0f4bee01c6e3eb228ee38a1bb5bb606882f25 | T1046, T1595, T1590 | Suricata |
| 1864249164377cf8d2ff18961574163c9d500e187b083b701bcb0e78d0cd3c11 | T1046, T1595 | Suricata |
| 000f7cd07e0281022a5f35a636d367bdf053b1eb894b6a4ade0979bf7b5b78ce | T1048, T1030, T1020, T1048.003 | Suricata |
| 0000f623c9fd98d55e9b53103cfcefaed7aa092565559001f569f8dbefed192f | T1071, T1071.004 | Suricata |
| 29d45e388cf77ac2ccdb47eab1a7071a28ebc9546564f403112dfa5365701d0e | T1046, T1595, T1590 | Suricata |
| 029e459d9b76a16369177ffb52fe1f7883d79f7e5bed2021706fd9e4eb04af5c | T1071 | Suricata |
| 001ef9057d7f47746f4978fbc09976005c6842d3e41982cc7a95c4af2c4a37b9 | T1048, T1030, T1020, T1048.003 | Suricata |
| 0b27f2adc6dabac369298e6c88d1a4bb6f5c131cbee994ab6fc8a9fe002ac79d | — | Wazuh |
| 12271a783f8591a7acc65492fe745f0987fb645d144a818fc25d7247de3ae932 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 014eef217f7a2ea5ccfc999cb72acda99fb36fcdc5d6eff303a46ed0f811f073 | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| 0ebd834ab532cab5309d838b77b0eba7c4b0441f849aa66af5425e20d49e6f22 | T1595, T1046 | Wazuh |
| 129b1236338fab11b47fb36f154c69d1d56b19d6857a6abbf4078d889111be22 | — | Wazuh |
| 410a9f8d646470c74ccc1b76d81ab89db565268706a841977f5dc7cb5c760735 | T1548, T1083, T1548.003 | Wazuh |
| 019dea85c4776973985657f64aa7030ab43a04af2c8fad9dee1c5a418e5c2e9d | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| 020410e27004955a551e290208d2bb1929de464e8acb41b65d1b7bca90a26b51 | T1595, T1046 | Wazuh |
| 042cb25af61842c0e87f4289f32fdd1522c11d8d5215fe44d606f9cbfe120d35 | — | Wazuh |
| 4b8a016a010b9d36515d2b3129d293fa1118d7b17ecd721395752bc156655246 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 050c397aec0e7261e3dcb1bd0ec318a2a8f98cf2869295a058ba9ed6b5d31658 | T1595, T1592, T1595.003 | Wazuh |
| 05733935c59fe63176264ae295e49ba15e036cc8141894baa859cb1ae0048a44 | T1595, T1046 | Wazuh |
| 6f0ac4e21a67c3058a237e58e5ca08b1318e8cb41394acb4ef482497ebce923d | T1078, T1078.003 | Wazuh |
| 7451d241ba542a907ca02d030fd3ea5a6cd60ecbde7ff07af59938f9b4c5be85 | — | Wazuh |
| 0d806ce32fde2dfa575d5eaaa833e31a9e5a0ce14e360347b609373bb5c2a981 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 6973fb86aaa3b2ef852a20d5389c5e3ef7c25d9e4d6a0df995b6fb845013d696 | T1595, T1592, T1595.003 | Wazuh |
| 4daf4a9f3118063f3343811bab8333674bb26014f979de7d84355396e2f3da84 | — | Wazuh |
| 2f5b44a0d07ec45d0596420d6196fdca44ea88ac4dccb71c7ef1e277741d0dd4 | — | Wazuh |
| 1f4171b905483d31ba20337b9d93d17cbe85436fb41057f5302ded9495d72701 | T1548, T1083, T1548.003 | Wazuh |
| 17f70a41414060d722940b5486129a62395fd53e4fa53a4dfa44aa7de9f94b7d | T1595, T1592, T1595.003 | Wazuh |
| 155037a5810abea31aa0e43053c5f50b4cf72080bcbbefc2ff44b8a12a576f6b | — | Wazuh |
| 5e8aa42e6a7eb1e9c046e8a532423b556f886487de70dd4cb38432a133734780 | T1078, T1078.003 | Wazuh |
| 5ffb88c578bc4c47621aec9e01e0796468d6aa2bc66278239dcf39f4b920aa83 | — | Wazuh |
| 224e529c11e574022875191be44bc2da1f5edc8dc1c74de14b7d9f63a44cae30 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 23cef4b2a13977b1d91d7e9eca03dd610efca5c36e1ef30a7c9c78ec45fd85a7 | — | Wazuh |
| 2c1a1e847ae4a1301533e1d15cffbc57eabe38ebb9930780c36486fb8737cf0c | T1078, T1078.003 | Wazuh |
| 03fe4d3c6979e9fde42af21de99365c84a6c4cc8255115e0658fc065f31efb07 | — | Wazuh |
| 5f9626bd1246f936dda5c6d5963436c2e154492c7d1290abbf5cebc8af7674e8 | T1548, T1087, T1548.003, T1087.001 | Wazuh |
| 035cddf184c9c823435d786f2e3642ceffed50dfd28051572264cf4aff3faaa2 | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| 0ae403f5b9e260e9c335d8bc8cb76fa235063a52c810e5086ae2ec0255423a50 | T1595, T1046 | Wazuh |
| 8c8366c71173a964d62fa47efb53f8f5d8942ac0523faf27c3f91eef298d0941 | T1078, T1078.003 | Wazuh |
| 0519e9f0bd3e480be1c91ff2e7ff19f2f67d563e3c2a811adb18146f47f3a263 | — | Wazuh |
| 777a579f7bb3abdd9a93008d58cd90f620afb9030a5c2ee91da66ec8b6e198f9 | T1548, T1518, T1548.003, T1518.001 | Wazuh |
| 006e5737dbee32122eae9448441ee3288c285ecfc8bb0a00e8dc1ba1adc017de | T1595, T1592, T1595.003, T1592.002 | Wazuh |
| 03ec7e19f2a35b1d9697973feea8496b3debd4c875ba9d6cc49486e1dc586d73 | T1595, T1046 | Wazuh |
| 0036ad7d8a5bbba0ddbd47a7d03a4c58167746d03a4987ce5c7f07102f55d4cb | — | Wazuh |
| 42a396fe9ec32f56b3c7f3f639059e8fb4c1da52447155d940ac8e229de3c0fa | T1548, T1083, T1548.003 | Wazuh |
| 00218be2bab8d6d6d1a31dfa29ae88d762ea688de65206a2140de6cf9b579751 | T1595, T1592, T1595.003 | Wazuh |
| a19f7dcaf1d365c1a11ec9efc449caec925a7c7b7e481ae4643891486f0f9bac | — | Wazuh |
| 02ddabf3403b7cb60e6dd0b4f7027208d5e81842c9cc17516b2eba9fdc43940a | — | Wazuh |
| 060beeb52bdf6fee86067c94eb814441a93b2ee06c1ef92b920cef6febef009d | T1548, T1083, T1548.003 | Wazuh |
| 0022bad5d6bba0e85c01b920e798ddc233e94f8388ea0278b87bddc3361db783 | T1595, T1592, T1595.003 | Wazuh |
| 2d46b0663f2240eb03b03a342249b84614b912f0d8eb9304cd023eb8c88d56d5 | — | Wazuh |
| 0089b8155fb372f3a12213e7ce35d0b20649f0c03fb119faa3376651dcedf210 | — | Wazuh |
| 65a32134475c16e60f6d1a007b908692a1000833f9fb4eaedd56602044aeb81e | T1595, T1595.003 | Wazuh |
| 067fe2a3499ec2c1cc14ae2a549601602c27d82d1b9c8732ef1fef17f7c7cb2e | — | Wazuh |
| 15e93b03d4d380d4bd7b3784c9411bd1fc6f6d9eef649a782558b8a6aab57b6e | — | Wazuh |
| e3355f810328c5a53c4f0523e1d28113b45ed21c93c39b4ce299c701c31fc8ef | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 9469ab04b77ce8bf5aed8a8f50d4efe8fef8c52a6457035fdc807eae0566ee89 | T1595, T1595.003 | Wazuh |
| 0d582365986d0e62c6ca22e66418e1312b344971427c6855e6db81abd5231ab9 | — | Wazuh |
| 0d707b6702f0e6ffa7cb84cad5c5152127274177a2f8f795344d0a36283e0151 | — | Wazuh |
| 24a621f3b28b8c45d8039dccdfc26a8d19aef710e751108e6f8e66cb89a7e326 | T1548, T1003, T1548.003, T1003.008 | Wazuh |
| 2e2521c116e404c4cb47c12823651929c0f2233038516727b788d80fafcb4b53 | T1595, T1595.003 | Wazuh |
| 016fc20bc6ebd02a7609ab95071f8fa034e8f60006890ff02c12b626265084a9 | T1078 | Wazuh |
| 02b1b6dd478e61f2f8538aab2c4c75e21f319f8527665f9dc21ca9a554ff5df3 | — | Wazuh |
| 315cbd0f939f52455d0220ecf9f5a7ef378ab87abd34a2dbc146b41cf2731c9f | T1548, T1083, T1548.003 | Wazuh |
| 4995f7c5bd15c488d0cdc6349b39e3a182cb131c8e5e330535cf7f6d3e2d38b7 | T1595, T1595.003 | Wazuh |
| 00b6073e8b83a655f851d1ed923dfb11c95898cd187795d0709c3c433cc8c5c1 | T1078 | Wazuh |
| c3692ffe6cbb7e188dff368e707d5ecb58fb978efa9adffa06485834f629242a | — | Wazuh |
| 4b41e2385521f7c0bda325202c664342051e73ab73dd11d9ad339ed641be6e79 | T1548, T1087, T1548.003, T1087.001 | Wazuh |
| 003a2cdc6f4d2e9c084f85d7dfe8f3d06253727cb399cb6d90c4a9c07814140e | T1595, T1592, T1595.003 | Wazuh |
| 14ac5c764fd74465a5c40162dd8417c1f5b74efbbeeed4398bd1a87ccfd1c8b4 | — | Wazuh |
| 0083517dab14ca92ff329a3df9ee56d86b884a41984d4d1dfe43ed3eb44462f1 | — | Wazuh |
| 10060104d3aa0cd873cfc214c504268a8bbe5f101d03b76b1e666f5bc50d5633 | T1548, T1087, T1548.003, T1087.001 | Wazuh |
| 0059f8591d2c5c9d6dc25e8c4208ba9d30ab6361b2b11ee00ec554d00562a4dd | T1595, T1592, T1595.003 | Wazuh |
| 11f9b5e9a71c2acda7472179882e11a9c4dc2ef97cea2d63be7e8b243d7a36cb | — | Wazuh |
| 002f52bb2108716d11e393850b9185eda097c92e9501ebe206754a93d7f116d8 | — | Wazuh |
| 26500d403e7e6ba373c6814efe74ace0e5f97263e44b23aa932d68741c16dd9d | T1548, T1078, T1548.003, T1078.003 | Wazuh |
| 00d7743582cef0d7d432ed0854591bf03c15fc0f0fe6c8d4e1cc7adedc6eb7e9 | T1595, T1595.003 | Wazuh |
| 02c54c6b088a92a3e4a15a5eba12293b51951c4815d2095a00da2acc6604ecf1 | — | Wazuh |
| 0084beec7946f69357c05ab9e3d8bb8cfc03f7edfe363ce11290f3e26af6b4a7 | — | Wazuh |
| 436f450ae22457597c1f6dd5b18235c72bde3c9b06af400aab8925f476ec2c14 | T1548, T1003, T1078, T1548.003, T1003.008, T1078.003 | Wazuh |
| 0015d6a8df641548e33f7cf52fb7dccdb988b3f255a0d59f6c88fd317bed0b6f | T1595, T1595.003 | Wazuh |
| 0f051b54d866dac034e6c9ff0602475b059b1a7b4839f15be36513077d8746f7 | — | Wazuh |
| 000465e6ea46ae18bbd699dc32378b1ec722fa220e765c44e94fdf104fde61c1 | T1078 | Wazuh |
| 47204b2fc49bf1ed5288596a1c6f0ee090eeb83d6118c54bb1a6777e99373cc2 | T1548, T1003, T1078, T1548.003, T1003.008, T1078.003 | Wazuh |
| 00edd92cad3bcce5791ed4cef6a90c0141fa166dc0b7ff0b004d2e693996c870 | T1595, T1595.003 | Wazuh |
| 01b68d1cd0a179186e4c7a5addf00a9b75300ec42ba2d7a4758be7f2379293f5 | T1078 | Wazuh |
| 0008ff162ed2ec5388487d9df2a8bd5ae6144c547677e3914b4ee86a9ba18f43 | — | Wazuh |
| 3621a1c5bdb7289db4da91f02e522050fa2f3420db0597542bdf9d8a877242ca | T1548, T1003, T1078, T1548.003, T1003.008, T1078.003 | Wazuh |
| 00355a433a348ec97be85270c372e7d793f900635eb2870dd94d06312013688f | T1595, T1595.003 | Wazuh |
| 0081cfd5a06446b1c6d814c17fbafb65f090bf1d7cee725f88d4315c50ac7781 | T1078 | Wazuh |
| 0040a15a59c44e44c5e01e3448bbdce053213e15401b2f6f887b117b4baa6525 | — | Wazuh |
| 2c67181782c70d2a7db544d9c4aa13ff4dc68e819a8d219b3cb2d850ec01ca26 | T1548, T1003, T1078, T1548.003, T1003.008, T1078.003 | Wazuh |
| 018b6fc619b42ed1820541b6383f2b726ab2bcff8223484d86656a92c80b2de0 | T1595, T1595.003 | Wazuh |
| 0010aabcb3188658fe440b7005fb6585fd9af3adb4effbc788f1f667f80cc172 | — | Wazuh |
| 001d230d5e4a0f48175d2d8be8303b94d8b7e9f471f8bcc3dfecff98a4c0b129 | — | Wazuh |
| 2a062a9bb188e057703ee03fa7892f493c64106e4d9ec391bc0329a8e9a518e5 | T1548, T1087, T1078, T1548.003, T1087.001, T1078.003 | Wazuh |
| 005817984f8a4f105a261887b35524b9cd34ada8fcfec42b17e385a9e279be03 | T1595, T1595.003 | Wazuh |
| 13de8ce0d547aa78487f6de0b21253d1d10c5495c803a1e10a52c758530512df | T1595, T1046 | Wazuh |
| 003f8af33dd7f4470769cbab71bccef5e3659ec62742cfd695f3980eafd2398e | — | Wazuh |
| 03111d68f4ec388913f30ce146d2b5188b05acf3b2ea66a4e473bd709c5acf45 | T1548, T1518, T1078, T1548.003, T1518.001, T1078.003 | Wazuh |
| 002403335a824e7021dab9da0ba39aee439c27daa83e295f84af96e8ec865ce9 | T1595, T1595.003 | Wazuh |
