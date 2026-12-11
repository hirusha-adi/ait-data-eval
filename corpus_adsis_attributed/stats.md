# ATT&CK technique frequencies in the reviewed AIT sample

**Valid Accounts (T1078) was the most frequent technique on malicious alerts.** It appeared on **46 of 174 (26.4%)**. Of those 46, the logs directly supported 35 and the AIT scenario supplied context for 11. **Local Accounts (T1078.003)** was the most frequent sub-technique, on 45 malicious alerts. Those 45 are included in the parent’s 46.

Across **all 222 alerts**, **Application Layer Protocol (T1071)** ranked first, with **69 (31.1%)**. The 27 malicious web-attack alerts account for all 27 directly supported assignments. The other 42 were protocol observations on legitimate traffic. [Reviewed events](events.json)

## What was counted

This snapshot uses Enterprise ATT&CK v19.2 and the 11 December 2026 review at corpus commit `5387eec`. Each count is the number of distinct alert IDs assigned a particular technique. A parent and child each contribute one assignment when both appear on an alert. Multiple sensors can report the same underlying action. The sampler targeted 30 records per source group, so the frequencies describe this sample. [Sampling method](../corpus_adsis/README.md) · [Review and evidence definitions](README.md)

| Reviewed classification | Alerts | Technique assignments | Distinct ATT&CK IDs | Median IDs per alert |
| --- | ---: | ---: | ---: | ---: |
| Malicious | 174 | 743 | 43 | 4 |
| Legitimate | 48 | 82 | 8 | 2 |
| Uncertain | 0 | 0 | 0 | — |
| **All alerts** | **222** | **825** | **46** | **3** |

Of the 30 alerts originally marked uncertain, 10 were classified as malicious and 20 as legitimate. Two original background candidates were reclassified as DNS exfiltration. All rankings below use these reviewed classifications. [Classification counts](summary.json)

## Frequency by technique

Each table is sorted by **all alerts**, with ties ordered by ATT&CK ID. The **malicious** column gives the count among the 174 reviewed malicious alerts. The three evidence columns sum to **all alerts** on each row.

- **Supported** means the recorded action or a matching observation supports the assignment.
- **Context** means the assignment relies on evidence linking the alert to an AIT attack step.
- **Candidate** means the protocol or operation made the technique plausible during review. All candidate assignments in this export occur on legitimate alerts.

### Parent techniques

The 27 parent IDs account for 508 assignments. Within the malicious group, Valid Accounts leads with 46, followed by Active Scanning with 38. Automated Exfiltration and Exfiltration Over Alternative Protocol tie at 32 and occur together on the same 32 alerts.

| ATT&CK ID | Technique | All alerts | Malicious | Supported | Context | Candidate |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| T1071 | Application Layer Protocol | 69 | 27 | 27 | 0 | 42 |
| T1078 | Valid Accounts | 46 | 46 | 35 | 11 | 0 |
| T1595 | Active Scanning | 38 | 38 | 25 | 13 | 0 |
| T1020 | Automated Exfiltration | 32 | 32 | 18 | 14 | 0 |
| T1048 | Exfiltration Over Alternative Protocol | 32 | 32 | 18 | 14 | 0 |
| T1548 | Abuse Elevation Control Mechanism | 30 | 30 | 9 | 21 | 0 |
| T1059 | Command and Scripting Interpreter | 27 | 27 | 27 | 0 | 0 |
| T1132 | Data Encoding | 27 | 27 | 27 | 0 | 0 |
| T1505 | Server Software Component | 27 | 27 | 27 | 0 | 0 |
| T1046 | Network Service Discovery | 24 | 21 | 8 | 13 | 3 |
| T1110 | Brute Force | 24 | 24 | 7 | 17 | 0 |
| T1030 | Data Transfer Size Limits | 18 | 18 | 18 | 0 | 0 |
| T1592 | Gather Victim Host Information | 18 | 18 | 18 | 0 | 0 |
| T1590 | Gather Victim Network Information | 16 | 14 | 1 | 13 | 2 |
| T1003 | OS Credential Dumping | 15 | 15 | 7 | 8 | 0 |
| T1087 | Account Discovery | 12 | 12 | 11 | 1 | 0 |
| T1496 | Resource Hijacking | 11 | 11 | 0 | 11 | 0 |
| T1105 | Ingress Tool Transfer | 10 | 7 | 7 | 0 | 3 |
| T1213 | Data from Information Repositories | 9 | 9 | 9 | 0 | 0 |
| T1555 | Credentials from Password Stores | 9 | 9 | 9 | 0 | 0 |
| T1083 | File and Directory Discovery | 5 | 5 | 0 | 5 | 0 |
| T1018 | Remote System Discovery | 3 | 0 | 0 | 0 | 3 |
| T1095 | Non-Application Layer Protocol | 2 | 2 | 2 | 0 | 0 |
| T1005 | Data from Local System | 1 | 1 | 1 | 0 | 0 |
| T1016 | System Network Configuration Discovery | 1 | 1 | 1 | 0 | 0 |
| T1518 | Software Discovery | 1 | 1 | 0 | 1 | 0 |
| T1552 | Unsecured Credentials | 1 | 1 | 1 | 0 | 0 |

### Sub-techniques

The 19 sub-technique IDs account for 317 assignments. Web Protocols appears on 40 alerts, including 13 legitimate candidates. The 32 malicious DNS exfiltration alerts carry T1048.003. The DNS command-and-control sub-technique, T1071.004, appears only as a candidate on 14 legitimate alerts.

| ATT&CK ID | Technique | All alerts | Malicious | Supported | Context | Candidate |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| T1078.003 | Local Accounts | 45 | 45 | 34 | 11 | 0 |
| T1071.001 | Web Protocols | 40 | 27 | 27 | 0 | 13 |
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | 32 | 32 | 18 | 14 | 0 |
| T1548.003 | Sudo and Sudo Caching | 30 | 30 | 9 | 21 | 0 |
| T1132.001 | Standard Encoding | 27 | 27 | 27 | 0 | 0 |
| T1505.003 | Web Shell | 27 | 27 | 27 | 0 | 0 |
| T1110.002 | Password Cracking | 24 | 24 | 7 | 17 | 0 |
| T1595.003 | Wordlist Scanning | 17 | 17 | 17 | 0 | 0 |
| T1003.008 | /etc/passwd and /etc/shadow | 15 | 15 | 7 | 8 | 0 |
| T1071.004 | DNS | 14 | 0 | 0 | 0 | 14 |
| T1496.001 | Compute Hijacking | 11 | 11 | 0 | 11 | 0 |
| T1059.004 | Unix Shell | 9 | 9 | 9 | 0 | 0 |
| T1213.006 | Databases | 9 | 9 | 9 | 0 | 0 |
| T1592.002 | Software | 7 | 7 | 7 | 0 | 0 |
| T1087.001 | Local Account | 3 | 3 | 2 | 1 | 0 |
| T1595.002 | Vulnerability Scanning | 3 | 3 | 3 | 0 | 0 |
| T1590.002 | DNS | 2 | 0 | 0 | 0 | 2 |
| T1518.001 | Security Software Discovery | 1 | 1 | 0 | 1 | 0 |
| T1552.001 | Credentials In Files | 1 | 1 | 1 | 0 | 0 |

## Where the assignments came from

Web attacks contributed **262 assignments (31.8%)** from **27 alerts (12.2%)**. All 27 carry Web Shell, Web Protocols and Standard Encoding, reflecting different aspects of the same requests. All 17 brute-force alerts rely on scenario context. They record CPU measurements or HTTP anomalies linked to separate observations of password cracking. [Web-shell example](results/0140.json) · [CPU example](results/0031.json)

| Reviewed group | Alerts | Assignments | Supported | Context | Candidate | Distinct IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Reconnaissance | 38 | 118 | 79 | 39 | 0 | 7 |
| Data exfiltration | 32 | 114 | 72 | 42 | 0 | 4 |
| Account switching | 30 | 60 | 50 | 10 | 0 | 2 |
| Privilege escalation | 30 | 133 | 54 | 79 | 0 | 11 |
| Web attacks | 27 | 262 | 262 | 0 | 0 | 21 |
| Brute force | 17 | 56 | 0 | 56 | 0 | 4 |
| Legitimate background | 48 | 82 | 0 | 0 | 82 | 8 |
| **Total** | **222** | **825** | **517** | **226** | **82** | **46** |

## Detector and scenario coverage

| Source detector | Alerts | Malicious | Legitimate |
| --- | ---: | ---: | ---: |
| AMiner | 116 | 104 | 12 |
| Wazuh | 56 | 47 | 9 |
| Suricata | 50 | 23 | 27 |

The alerts span 14 January to 8 February 2022 (UTC) across eight AIT scenarios. Santos contributed 34 alerts, Russellmitchell 29, Harrison and Wilson 28 each, Shaw 27, Wheeler 26, and Fox and Wardbeck 25 each. Detector and scenario counts use the source metadata joined by `event_id`. [Source records](source/labels.jsonl)

To reproduce the technique rankings, group `mitre_attributions` from the combined `events.json` by `id` and `basis`, counting distinct `event_id` values. For the malicious column, select `classification_review.classification == "malicious"`. The category files contain alternate views of those same events. [Canonical events](events.json) · [Verification totals](verification.json)

## MITRE ATT&CK techniques by alert ID

Source system identifies the detector that generated the alert. All 50 Suricata rows came from Suricata EVE records collected through Wazuh. Ten of the 56 Wazuh rows came from Wazuh rules that read Suricata’s `fast.log`. The export uses a Splunk-compatible schema. No alert lists Splunk as its source detector. [Source records](source/labels.jsonl)

| Source system | Alert count | Share of all alerts |
| --- | ---: | ---: |
| AMiner | 116 | 52.3% |
| Wazuh | 56 | 25.2% |
| Suricata | 50 | 22.5% |
| Splunk | 0 | 0.0% |
| **Total** | **222** | **100.0%** |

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
