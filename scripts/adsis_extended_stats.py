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

    def ranking(field, child):
        ids = [tid for tid in freq if ("." in tid) == child]
        highest = max(freq[i][field] for i in ids)
        top = [f"**{names[i]} ({i})**" for i in sorted(ids) if freq[i][field] == highest]
        level = "sub-technique" if child else "parent technique"
        winners = " and ".join(top)
        if len(top) > 1:
            return f"{winners} tied for the most frequent {level}, with {highest} alerts each."
        return f"{winners} was the most frequent {level}, appearing on {highest} alerts."

    heading("# ATT&CK technique frequencies in the extended AIT sample")
    paragraph(f"Across all {total} alerts, " + ranking("all", False) + " " + ranking("all", True))
    paragraph(f"Among the {len(classes['malicious'])} reviewed malicious alerts, " + ranking("malicious", False)
              + " " + ranking("malicious", True) + " [Reviewed events](events.json)")
    first = min((tid for tid in freq if "." not in tid), key=lambda tid: (-freq[tid]["all"], tid))
    top = freq[first]
    paragraph(f"Of the {top['all']} assignments for {names[first]}, {top['supported']} were directly supported, "
              f"{top['scenario_context']} relied on scenario context and {top['telemetry_candidate']} were telemetry candidates.")
    heading("## What was counted")
    paragraph(f"The first {inherited_count} alerts come from the original attributed sample. The other {total-inherited_count} "
              "were sampled by detector from the deduplicated full corpus. Frequencies describe this sample. Each alert "
              "contributes at most one count per ID. A parent and its child each count once when both are assigned. "
              "Two detectors may observe the same activity. [Sampling and review](README.md)")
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
    table(["Source classification", *[c.capitalize() for c in CLASSES], "Source total"],
          [[c.capitalize(), *[matrix[c, r] for r in CLASSES], sum(matrix[c, r] for r in CLASSES)] for c in CLASSES])
    heading("## Frequency by technique")
    paragraph("Supported assignments have evidence for the behavior. Context assignments rely on an AIT attack step "
              "or corroborating observation. Candidate assignments identify a possible interpretation of the telemetry. "
              "Each row counts distinct alerts. The three evidence columns sum to the all-alert count.")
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
    heading("## MITRE ATT&CK techniques by alert ID")
    paragraph("The source system is the detector on the source record. Wazuh also collected Suricata alerts. "
              "The export uses a Splunk-compatible schema. An em dash in the technique column means the evidence review assigned no ID.")
    totals = Counter(detector.values())
    table(["Source system", "Alert count", "Share of all alerts"],
          [[label, totals[t], share(totals[t])] for t, label in TOOLS.items()] + [["Splunk", 0, "0.0%"], ["Total", total, "100.0%"]])
    table(["Alert ID", "MITRE ATT&CK technique IDs", "Source system"],
          [[e["alert_id"], ", ".join(e["mitre_techniques"]) or "—", TOOLS[detector[e["event_id"]]]] for e in events])
    return "\n".join(lines)
