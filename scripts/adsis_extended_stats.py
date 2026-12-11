"""Render the extended corpus report from the canonical events and detector metadata."""

from collections import Counter, defaultdict
from statistics import median

TOOLS = {"aminer": "AMiner", "wazuh": "Wazuh", "suricata": "Suricata"}
CLASSES = ("malicious", "legitimate", "uncertain")
BASES = ("supported", "scenario_context", "telemetry_candidate")


def classification(event):
    return event["classification_review"]["classification"]


def category(event):
    return event["classification_review"]["attack_category"] or classification(event)


def describe(events):
    mappings = [m for e in events for m in e["mitre_attributions"]]
    return {
        "records": len(events),
        "assignments": len(mappings),
        "distinct_ids": len({m["id"] for m in mappings}),
        "assignments_by_basis": dict(Counter(m["basis"] for m in mappings)),
        "records_by_basis": dict(Counter(e["mitre_label_provenance"]["status"] for e in events)),
        "records_with_multiple": sum(len(e["mitre_techniques"]) > 1 for e in events),
        "records_without_assignments": sum(not e["mitre_techniques"] for e in events),
        "parent_assignments": sum("." not in m["id"] for m in mappings),
        "subtechnique_assignments": sum("." in m["id"] for m in mappings),
    }


def report(events, sources, inherited_count):
    lines = []
    def paragraph(words):
        lines.extend([words, ""])

    def heading(title):
        paragraph(title)

    def table(headers, rows):
        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows:
            lines.append("| " + " | ".join(map(str, row)) + " |")
        lines.append("")

    total = len(events)
    def share(n):
        return f"{100*n/total:.1f}%"

    classes = {c: [e for e in events if classification(e) == c] for c in CLASSES}
    freq = defaultdict(Counter)
    names = {}
    for e in events:
        for m in e["mitre_attributions"]:
            counts = freq[m["id"]]
            counts["all"] += 1
            counts[classification(e)] += 1
            counts[m["basis"]] += 1
            names[m["id"]] = m["name"]

    def ranking(field, child, denominator):
        ids = [tid for tid in freq if ("." in tid) == child]
        highest = max(freq[i][field] for i in ids)
        top = [f"**{names[i]} ({i})**" for i in sorted(ids) if freq[i][field] == highest]
        level = "sub-technique" if child else "parent technique"
        winners = " and ".join(top)
        percentage = f"{highest / denominator:.1%}"
        if len(top) > 1:
            return f"{winners} tied for the most frequent {level}, with {highest} alerts each ({percentage})."
        return f"{winners} was the most frequent {level}, appearing on {highest} alerts ({percentage})."

    heading("# ATT&CK technique frequencies in the extended AIT sample")
    malicious_total = len(classes["malicious"])
    paragraph(f"Among the {malicious_total} reviewed malicious alerts, " + ranking("malicious", False, malicious_total)
              + " " + ranking("malicious", True, malicious_total) + " [Reviewed events](events.json)")
    paragraph(f"Across all {total} alerts, " + ranking("all", False, total) + " " + ranking("all", True, total))
    first = min((tid for tid in freq if "." not in tid), key=lambda tid: (-freq[tid]["all"], tid))
    top = freq[first]
    paragraph(f"Of the {top['all']} assignments for {names[first]}, {top['supported']} were directly supported, "
              f"{top['scenario_context']} relied on scenario context and {top['telemetry_candidate']} were telemetry candidates.")
    heading("## What was counted")
    paragraph(f"The first {inherited_count} alerts come from the original attributed sample. The other {total-inherited_count} "
              "were sampled by detector from the deduplicated full corpus. Frequencies describe this sample. Each alert "
              "contributes at most one count per ID. A parent and its child each count once when both are assigned. "
              "Two detectors may observe the same activity. The reviews use Enterprise ATT&CK v19.2. "
              "[Sampling and review](README.md) · [Review date and catalog checksum](manifest.json)")
    rows = []
    for name, group in [*classes.items(), ("All alerts", events)]:
        d = describe(group)
        mid = format(median([len(e["mitre_techniques"]) for e in group]), "g") if group else "—"
        rows.append([name.capitalize(), len(group), d["assignments"], d["distinct_ids"], mid, d["records_without_assignments"]])
    table(["Reviewed classification", "Alerts", "Technique assignments", "Distinct ATT&CK IDs", "Median IDs per alert", "Alerts with no IDs"], rows)
    rows = []
    for name, group in (("Original", events[:inherited_count]), ("Added", events[inherited_count:])):
        d = describe(group)
        counts = Counter(map(classification, group))
        rows.append([name, len(group), *[counts[c] for c in CLASSES], d["assignments"], d["records_with_multiple"]])
    table(["Sample", "Alerts", "Malicious", "Legitimate", "Uncertain", "Assignments", "Alerts with multiple IDs"], rows)
    heading("### Source classification and review outcome")
    matrix = Counter((e["classification_review"]["source_classification"], classification(e)) for e in events)
    recent = Counter((e["classification_review"]["source_classification"], classification(e)) for e in events[inherited_count:])
    transitions = ", ".join(f"{matrix['uncertain', c]} {c}" for c in CLASSES if matrix["uncertain", c])
    new_transitions = ", ".join(f"{recent['uncertain', c]} {c}" for c in CLASSES if recent["uncertain", c])
    paragraph(f"The reviews classified the originally uncertain alerts as {transitions}. Among the additions, "
              f"the corresponding counts were {new_transitions}. Each alert’s classification review contains its "
              "reason and evidence. [Classification totals](summary.json) · [Numbered reviews](results/)")
    table(["Source classification", *[c.capitalize() for c in CLASSES], "Source total"],
          [[c.capitalize(), *[matrix[c, r] for r in CLASSES], sum(matrix[c, r] for r in CLASSES)] for c in CLASSES])
    heading("## Frequency by technique")
    paragraph("Each row counts distinct alerts, sorted by frequency across the sample and then by ATT&CK ID. "
              "The malicious column counts alerts in the reviewed malicious class. The three evidence columns sum to the all-alert count.")
    paragraph("- **Supported** means the alert or a matching observation shows the behavior.\n"
              "- **Context** means the technique relies on an AIT attack step or corroborating record.\n"
              "- **Candidate** means the observed protocol or operation makes the technique plausible.")
    for child, title in ((False, "Parent techniques"), (True, "Sub-techniques")):
        heading("### " + title)
        ids = sorted((tid for tid in freq if ("." in tid) == child), key=lambda tid: (-freq[tid]["all"], tid))
        paragraph(f"{len(ids)} distinct IDs account for {sum(freq[tid]['all'] for tid in ids)} assignments.")
        table(["ATT&CK ID", "Technique", "All alerts", "Malicious", "Supported", "Context", "Candidate"],
              [[tid, names[tid], *[freq[tid][key] for key in ("all", "malicious", *BASES)]] for tid in ids])
    heading("## Where the assignments came from")
    rows = []
    for cat in sorted({category(e) for e in events}) + ["Total"]:
        group = events if cat == "Total" else [e for e in events if category(e) == cat]
        d = describe(group)
        rows.append([cat.replace("_", " ").capitalize(), len(group), d["assignments"],
                     *[d["assignments_by_basis"].get(b, 0) for b in BASES], d["distinct_ids"]])
    table(["Reviewed group", "Alerts", "Assignments", "Supported", "Context", "Candidate", "Distinct IDs"], rows)
    d = describe(events)
    paragraph(f"{d['records_with_multiple']} alerts have multiple assigned IDs, including parents and children. "
              f"{d['records_without_assignments']} have no assigned ID. [Review totals](summary.json)")
    assignment_examples = {}
    for number, event in enumerate(events[inherited_count:], inherited_count + 1):
        for mapping in event["mitre_attributions"]:
            basis = mapping["basis"]
            if basis not in assignment_examples:
                assignment_examples[basis] = (number, event, f"{mapping['name']} ({mapping['id']})")
        if not event["mitre_attributions"]:
            assignment_examples.setdefault("insufficient_evidence", (number, event, "No ID assigned"))
    heading("### Examples from the added alerts")
    rows = []
    for basis, label in (("supported", "Supported"), ("scenario_context", "Context"),
                         ("telemetry_candidate", "Candidate"), ("insufficient_evidence", "Insufficient evidence")):
        if basis in assignment_examples:
            number, event, assignment = assignment_examples[basis]
            receipt = f"{number:04d}"
            rows.append([label, classification(event).capitalize(), event["signature"], assignment,
                         f"[{receipt}](results/{receipt}.json)"])
    table(["Evidence", "Classification", "Detector observation", "Example assignment", "Review"], rows)
    heading("## Detector and scenario coverage")
    detector = {r["event_id"]: r["additional_fields"]["detector"] for r in sources}
    rows = []
    for tool, label in TOOLS.items():
        group = [e for e in events if detector[e["event_id"]] == tool]
        old = sum(detector[e["event_id"]] == tool for e in events[:inherited_count])
        counts = Counter(map(classification, group))
        rows.append([label, old, len(group) - old, len(group), *[counts[c] for c in CLASSES]])
    table(["Source detector", "Original", "Added", "Total", "Malicious", "Legitimate", "Uncertain"], rows)
    scenarios = defaultdict(Counter)
    for r in sources:
        meta = r["additional_fields"]
        scenarios[meta["scenario"]][meta["detector"]] += 1
    table(["AIT scenario", *TOOLS.values(), "Alerts"],
          [[s, *[counts[t] for t in TOOLS], sum(counts.values())] for s, counts in sorted(scenarios.items())])
    dates = sorted(e["timestamp"][:10] for e in events)
    paragraph(f"Alert dates run from {dates[0]} through {dates[-1]} UTC. [Source records](source/labels.jsonl)")
    paragraph("To reproduce the rankings, group `mitre_attributions` by `id` and `basis` and count distinct "
              "`event_id` values. Use `classification_review.classification` to filter the malicious alerts. "
              "The category files contain alternate views of the same alerts. [Canonical events](events.json) · "
              "[Verification totals](verification.json)")
    heading("## MITRE ATT&CK techniques by alert ID")
    eve = sum(r["source"] == "/var/log/suricata/eve.json" and detector[r["event_id"]] == "suricata"
              and r["additional_fields"]["original_file"].endswith("_wazuh.json") for r in sources)
    fast = sum(r["source"] == "/var/log/suricata/fast.log" and detector[r["event_id"]] == "wazuh" for r in sources)
    paragraph(f"The source system is the detector that generated the alert. Wazuh collected {eve} alerts from "
              f"Suricata’s EVE log, and Wazuh rules generated {fast} alerts from Suricata’s `fast.log`. "
              "The export uses a Splunk-compatible schema. An em dash means the review assigned no technique. "
              "[Source records](source/labels.jsonl)")
    totals = Counter(detector.values())
    table(["Source system", "Alert count", "Share of all alerts"],
          [[label, totals[t], share(totals[t])] for t, label in TOOLS.items()] + [["Splunk", 0, "0.0%"], ["Total", total, "100.0%"]])
    table(["Alert ID", "MITRE ATT&CK technique IDs", "Source system"],
          [[e["alert_id"], ", ".join(e["mitre_techniques"]) or "—", TOOLS[detector[e["event_id"]]]] for e in events])
    return "\n".join(lines)
