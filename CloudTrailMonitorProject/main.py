import json
import os
from collections import Counter, defaultdict
from datetime import datetime
from typing import Optional

LOG_DIR = "logs"
OUTPUT_DIR = "output"

SEVERITY_SCORES = {
    "CRITICAL": 9,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}


def parse_time(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def load_logs(folder: str) -> list[dict]:
    events = []

    if not os.path.isdir(folder):
        raise FileNotFoundError(
            f"Log directory not found: {folder}. "
            "Run this script from the project root or fix LOG_DIR."
        )

    for filename in os.listdir(folder):
        if filename.endswith(".json"):
            filepath = os.path.join(folder, filename)
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
                if "Records" in data and isinstance(data["Records"], list):
                    events.extend(data["Records"])

    return events


def get_user_type(event: dict) -> str:
    return event.get("userIdentity", {}).get("type", "Unknown")


def get_user_arn(event: dict) -> str:
    return event.get("userIdentity", {}).get("arn", "Unknown")


def get_mfa_status(event: dict) -> str:
    return (
        event.get("userIdentity", {})
        .get("sessionContext", {})
        .get("attributes", {})
        .get("mfaAuthenticated", "unknown")
    )


def get_event_id(event: dict) -> str:
    return event.get("eventID", "UnknownEventID")


def get_source_ip(event: dict) -> str:
    return event.get("sourceIPAddress", "UnknownIP")


def get_error_code(event: dict) -> Optional[str]:
    return event.get("errorCode")


def get_event_name(event: dict) -> str:
    return event.get("eventName", "UnknownEvent")


def get_event_source(event: dict) -> str:
    return event.get("eventSource", "UnknownSource")


def is_external_ip(ip: str) -> bool:
    if not ip or ip == "UnknownIP":
        return False

    if ip.startswith(("10.", "192.168.", "127.")):
        return False

    if ip.startswith("172."):
        try:
            second_octet = int(ip.split(".")[1])
            if 16 <= second_octet <= 31:
                return False
        except (IndexError, ValueError):
            pass

    if ip.startswith(("cloudtrail.amazonaws.com", "AWS Internal")):
        return False

    return True


def dedupe_events(events: list[dict]) -> list[dict]:
    seen = set()
    deduped = []

    for event in events:
        event_id = get_event_id(event)
        if event_id not in seen:
            seen.add(event_id)
            deduped.append(event)

    return deduped


def classify_behavior(
    category: str,
    events: list[dict],
    user: str,
    source_ip: str,
    anomaly_flags: list[str],
) -> list[str]:
    classifications = []
    event_names = [get_event_name(e) for e in events]
    event_sources = [get_event_source(e) for e in events]
    unique_sources = len(set(event_sources))
    event_count = len(events)

    if "Root Without MFA" == category:
        classifications.append("Privileged access misuse")

    if event_count >= 10 and unique_sources >= 3:
        classifications.append("Possible reconnaissance activity")

    if event_count >= 20:
        classifications.append("High-volume console/API activity")

    if is_external_ip(source_ip):
        classifications.append("External source activity")

    if any("List" in name or "Describe" in name or "Get" in name for name in event_names):
        if event_count >= 8:
            classifications.append("Automated API enumeration pattern")

    if "Repeated error pattern" in anomaly_flags:
        classifications.append("Repeated failed API interaction")

    return list(dict.fromkeys(classifications))


def calculate_risk_score(
    severity: str,
    category: str,
    user: str,
    source_ip: str,
    events: list[dict],
    anomaly_flags: list[str],
) -> int:
    score = 0
    event_count = len(events)
    unique_sources = len(set(get_event_source(e) for e in events))

    score += SEVERITY_SCORES.get(severity, 0) * 10

    if "Root" in user:
        score += 20

    if category == "Root Without MFA":
        score += 25

    if is_external_ip(source_ip):
        score += 10

    if event_count >= 20:
        score += 15
    elif event_count >= 10:
        score += 10
    elif event_count >= 5:
        score += 5

    if unique_sources >= 4:
        score += 10
    elif unique_sources >= 2:
        score += 5

    if "Repeated error pattern" in anomaly_flags:
        score += 5

    return min(score, 100)


def build_aggregated_finding(
    severity: str,
    category: str,
    user: str,
    source_ip: str,
    events: list[dict],
    details: str,
    anomaly_flags: Optional[list[str]] = None,
) -> dict:
    sorted_events = sorted(events, key=lambda e: e.get("eventTime", ""))
    first_event = sorted_events[0]
    last_event = sorted_events[-1]

    event_counter = Counter(get_event_name(e) for e in sorted_events)
    source_counter = Counter(get_event_source(e) for e in sorted_events)

    flags = anomaly_flags or []
    behavior = classify_behavior(category, sorted_events, user, source_ip, flags)
    risk_score = calculate_risk_score(
        severity=severity,
        category=category,
        user=user,
        source_ip=source_ip,
        events=sorted_events,
        anomaly_flags=flags,
    )

    return {
        "severity": severity,
        "severityScore": SEVERITY_SCORES[severity],
        "riskScore": risk_score,
        "category": category,
        "user": user,
        "sourceIPAddress": source_ip,
        "eventCount": len(sorted_events),
        "timeRange": {
            "start": first_event.get("eventTime", "Unknown"),
            "end": last_event.get("eventTime", "Unknown"),
        },
        "topEvents": event_counter.most_common(5),
        "topSources": source_counter.most_common(5),
        "details": details,
        "anomalyFlags": flags,
        "behaviorClassification": behavior,
        "sampleEventIDs": [get_event_id(e) for e in sorted_events[:5]],
    }


def detect_root_without_mfa(events: list[dict]) -> list[dict]:
    grouped = defaultdict(list)

    for event in events:
        if get_user_type(event) == "Root" and get_mfa_status(event) == "false":
            key = (get_user_arn(event), get_source_ip(event))
            grouped[key].append(event)

    findings = []
    for (user, source_ip), grouped_events in grouped.items():
        anomaly_flags = [
            "Root account activity detected",
            "MFA disabled for root session",
        ]

        if len(grouped_events) >= 10:
            anomaly_flags.append("High-volume activity from same session")

        findings.append(
            build_aggregated_finding(
                severity="CRITICAL",
                category="Root Without MFA",
                user=user,
                source_ip=source_ip,
                events=grouped_events,
                details="Root account performed actions without MFA. This is a high-risk cloud security issue.",
                anomaly_flags=anomaly_flags,
            )
        )

    return findings


def detect_root_usage(events: list[dict]) -> list[dict]:
    grouped = defaultdict(list)

    for event in events:
        if get_user_type(event) == "Root":
            key = (get_user_arn(event), get_source_ip(event))
            grouped[key].append(event)

    findings = []
    for (user, source_ip), grouped_events in grouped.items():
        findings.append(
            build_aggregated_finding(
                severity="HIGH",
                category="Root Account Usage",
                user=user,
                source_ip=source_ip,
                events=grouped_events,
                details="Root account activity was detected. Root usage should be minimized and tightly controlled.",
                anomaly_flags=["Privileged account usage"],
            )
        )

    return findings


def detect_api_errors(events: list[dict], min_count: int = 2) -> list[dict]:
    grouped = defaultdict(list)

    for event in events:
        error_code = get_error_code(event)
        if error_code:
            key = (get_user_arn(event), get_source_ip(event), error_code)
            grouped[key].append(event)

    findings = []
    for (user, source_ip, error_code), grouped_events in grouped.items():
        if len(grouped_events) < min_count:
            continue

        anomaly_flags = ["API error observed"]

        if len(grouped_events) >= 3:
            anomaly_flags.append("Repeated error pattern")

        findings.append(
            build_aggregated_finding(
                severity="MEDIUM",
                category="API Error Pattern",
                user=user,
                source_ip=source_ip,
                events=grouped_events,
                details=f"Repeated API error detected: {error_code}",
                anomaly_flags=anomaly_flags,
            )
        )

    return findings


def remove_shadowed_findings(findings: list[dict]) -> list[dict]:
    critical_root_pairs = set()

    for finding in findings:
        if finding["category"] == "Root Without MFA":
            critical_root_pairs.add((finding["user"], finding["sourceIPAddress"]))

    filtered = []
    for finding in findings:
        pair = (finding["user"], finding["sourceIPAddress"])
        if (
            finding["category"] == "Root Account Usage"
            and pair in critical_root_pairs
        ):
            continue
        filtered.append(finding)

    return filtered


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 99),
            -f["riskScore"],
            -f["eventCount"],
            f["timeRange"]["start"],
        ),
    )


def print_summary(total_events: int, deduped_events: int, findings: list[dict]) -> None:
    severity_counts = Counter(f["severity"] for f in findings)
    category_counts = Counter(f["category"] for f in findings)

    print("\n" + "=" * 86)
    print("CLOUDTRAIL DETECTION REPORT")
    print("=" * 86)
    print(f"Raw events loaded       : {total_events}")
    print(f"Unique events analyzed  : {deduped_events}")
    print(f"Aggregated findings     : {len(findings)}")
    print("-" * 86)
    print("Findings by severity")
    print(f"  CRITICAL : {severity_counts.get('CRITICAL', 0)}")
    print(f"  HIGH     : {severity_counts.get('HIGH', 0)}")
    print(f"  MEDIUM   : {severity_counts.get('MEDIUM', 0)}")
    print(f"  LOW      : {severity_counts.get('LOW', 0)}")
    print("-" * 86)
    print("Findings by category")
    for category, count in category_counts.items():
        print(f"  {category}: {count}")
    print("=" * 86)


def print_findings(findings: list[dict]) -> None:
    print("\nTOP FINDINGS")
    print("=" * 86)

    if not findings:
        print("No findings detected.")
        print("=" * 86)
        return

    for i, finding in enumerate(findings, start=1):
        print(f"[{i}] {finding['severity']} | {finding['category']} | Risk Score: {finding['riskScore']}/100")
        print(f"    User        : {finding['user']}")
        print(f"    Source IP   : {finding['sourceIPAddress']}")
        print(f"    Time Range  : {finding['timeRange']['start']}  ->  {finding['timeRange']['end']}")
        print(f"    Event Count : {finding['eventCount']}")
        print(f"    Detail      : {finding['details']}")

        if finding["topEvents"]:
            top_events_str = ", ".join(
                [f"{name} ({count})" for name, count in finding["topEvents"]]
            )
            print(f"    Top Events  : {top_events_str}")

        if finding["anomalyFlags"]:
            flags_str = "; ".join(finding["anomalyFlags"])
            print(f"    Flags       : {flags_str}")

        if finding["behaviorClassification"]:
            behavior_str = "; ".join(finding["behaviorClassification"])
            print(f"    Behavior    : {behavior_str}")

        print("-" * 86)


def write_outputs(findings: list[dict]) -> None:
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    with open(os.path.join(OUTPUT_DIR, "findings.json"), "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    with open(os.path.join(OUTPUT_DIR, "summary.txt"), "w", encoding="utf-8") as f:
        f.write("CLOUDTRAIL DETECTION REPORT\n")
        f.write("=" * 86 + "\n\n")

        for i, finding in enumerate(findings, start=1):
            f.write(f"[{i}] {finding['severity']} | {finding['category']} | Risk Score: {finding['riskScore']}/100\n")
            f.write(f"  User        : {finding['user']}\n")
            f.write(f"  Source IP   : {finding['sourceIPAddress']}\n")
            f.write(f"  Time Range  : {finding['timeRange']['start']} -> {finding['timeRange']['end']}\n")
            f.write(f"  Event Count : {finding['eventCount']}\n")
            f.write(f"  Detail      : {finding['details']}\n")

            if finding["topEvents"]:
                top_events_str = ", ".join(
                    [f"{name} ({count})" for name, count in finding["topEvents"]]
                )
                f.write(f"  Top Events  : {top_events_str}\n")

            if finding["anomalyFlags"]:
                flags_str = "; ".join(finding["anomalyFlags"])
                f.write(f"  Flags       : {flags_str}\n")

            if finding["behaviorClassification"]:
                behavior_str = "; ".join(finding["behaviorClassification"])
                f.write(f"  Behavior    : {behavior_str}\n")

            f.write("-" * 86 + "\n")


def main() -> None:
    raw_events = load_logs(LOG_DIR)
    deduped_events = dedupe_events(raw_events)

    findings = []
    findings.extend(detect_root_without_mfa(deduped_events))
    findings.extend(detect_root_usage(deduped_events))
    findings.extend(detect_api_errors(deduped_events, min_count=2))

    findings = remove_shadowed_findings(findings)
    findings = sort_findings(findings)

    print_summary(len(raw_events), len(deduped_events), findings)
    print_findings(findings)
    write_outputs(findings)

    print("\nSaved output to:")
    print(f"  {OUTPUT_DIR}/findings.json")
    print(f"  {OUTPUT_DIR}/summary.txt")


if __name__ == "__main__":
    main()