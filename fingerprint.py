"""يعرض ملخص النشاط المحلي من سجل المشروع."""

import json
from collections import Counter
from pathlib import Path

LOG = Path(__file__).with_name("events.jsonl")


def summarize(lines):
    profiles = {}
    skipped = 0
    for line in lines:
        try:
            row = json.loads(line)
            ip = row["ip"]
            if not isinstance(ip, str):
                raise ValueError
            label = row.get("label") or "unknown"
            observed = float(row.get("risk", 0))
            predicted = float(row.get("ml_risk", 0))
            if predicted > observed or (predicted == observed and label == "unclassified"):
                label = row.get("ml_label") or label
            # السجل القديم يسجل منع الدخول المتكرر أحياناً بدرجة صفر.
            risk = max(observed, predicted, 0.8 if label == "brute_force" else 0)
        except (ValueError, KeyError, TypeError):
            skipped += 1
            continue
        profile = profiles.setdefault(ip, {"agents": set(), "behavior": Counter(),
                                          "alerts": Counter(), "peak": 0.0, "visits": {}})
        if row.get("user_agent"):
            profile["agents"].add(row["user_agent"])
        profile["behavior"][label] += 1
        profile["peak"] = max(profile["peak"], risk)
        signals = row.get("security_signals", {})
        alert_labels = set(signals)
        if risk >= 0.7:
            alert_labels.add(label)
        profile["alerts"].update(alert_labels)
        if signals:
            profile["peak"] = max(profile["peak"], 0.7)
            profile.setdefault("reasons", {}).update(signals)
        # السجلات القديمة وأوامر الطرفية تبقى ضمن ملخص العنوان فقط.
        visit_id = row.get("visit_id")
        if isinstance(visit_id, str) and visit_id:
            visit = profile["visits"].setdefault(visit_id, {"events": 0, "traps": 0,
                                                            "config_reads": 0, "uses_after_read": 0})
            visit["events"] += 1
            event = row.get("event")
            if event == "decoy_config_requested":
                visit["config_reads"] += 1
            if event == "decoy_credential_used" and visit["config_reads"]:
                visit["uses_after_read"] += 1
            if event in ("honeytoken_triggered", "decoy_credential_used"):
                visit["traps"] += 1
    return profiles, skipped


def main():
    if not LOG.exists():
        print("No events yet. Open the factory panel, then run this report again.")
        return
    with LOG.open(encoding="utf-8") as file:
        profiles, skipped = summarize(file)
    for ip, profile in profiles.items():
        peak = profile["peak"]
        level = "HIGH" if peak >= 0.7 else "MEDIUM" if peak >= 0.3 else "LOW"
        print("\nFactory honeypot - activity report")
        print(f"IP address: {ip}")
        for agent in sorted(profile["agents"]):
            print("User-Agent:", json.dumps(agent, ensure_ascii=True))
        if not profile["agents"]:
            print("User-Agent: Not recorded")
        print(f"Highest risk: {peak:.2f} / 1.00 ({level})")
        for title, counts in (("Activity", profile["behavior"]), ("Alerts", profile["alerts"])):
            print(f"\n{title} ({sum(counts.values())})")
            for label, count in counts.most_common():
                print(f"  {label.replace('_', ' '):<24} {count}")
        for label, reason in profile.get("reasons", {}).items():
            print(f"  {label}: {reason}")
        if profile["visits"]:
            print("\nWeb sessions           Events   Trap hits   Config reads   Uses after read")
            for visit_id, visit in profile["visits"].items():
                print(f"  {visit_id:<20} {visit['events']:>6}   {visit['traps']:>9}"
                      f"   {visit['config_reads']:>12}   {visit['uses_after_read']:>15}")
    if skipped:
        print("Skipped unreadable lines:", skipped)


if __name__ == "__main__":
    main()
