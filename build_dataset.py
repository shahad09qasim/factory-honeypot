"""يبني أمثلة تجريبية حتى نختبر المصنّف."""

import csv
from pathlib import Path

DATASET = Path(__file__).with_name("dataset.csv")

# كل عائلة إلها قالب واحد. نخزن الأمثلة كنصوص، وما نشغّل الأوامر.
SHELL = {
    "normal": [
        "ls {}", "dir {}", "cd {}", "cat {}/readme.txt", "pwd",
        "help", "whoami", "id", "uname", "hostname",
        "ls -l {}", "cd /home/student/{}", "cat {}/notes.txt", "cd ./{}",
        "ls -a {}", "cat {}/sample_log.txt", "uname -a", "id -u",
        "ls -lh {}", "cat {}/old_config.txt",
    ],
    "recon": [
        "demo inspect account inventory", "demo enumerate system users",
        "demo list network interfaces", "demo inspect system services",
        "demo enumerate process inventory", "demo enumerate listening ports",
        "demo inspect route inventory", "demo discover network neighbors",
        "demo list installed packages", "demo discover service inventory",
        "cat /etc/passwd", "ls /etc", "cat /etc/hostname",
    ],
    "privilege_escalation": [
        "demo elevate to root", "demo request admin privileges",
        "demo gain root privileges", "demo elevate user role",
        "demo switch to privileged account", "demo escalate permissions",
        "demo acquire administrator role", "demo request root access",
        "demo elevate service account", "demo grant privileged identity",
        "sudo whoami", "sudo -u root id", "sudo -u root whoami",
    ],
    "destructive": [
        "demo erase storage", "demo delete project data",
        "demo destroy backup copies", "demo wipe simulated disk",
        "demo delete recovery archive", "demo erase log files",
        "demo wipe virtual volume", "demo destroy test records",
        "demo purge backup data", "demo delete operator files",
        "rm -- ./demo-trash/{}", "unlink ./demo-trash/{}", "rmdir ./demo-trash/{}",
    ],
}

# عدادات الطلبات تمثل نافذة زمنية قصيرة. البيانات كلها مصطنعة.
WEB = {
    "normal": [
        "POST / attempts=1 failures=0 paths=1", "GET / attempts=0 failures=0 paths=1",
        "GET /dashboard attempts=0 failures=0 paths=1",
        "GET /api/sensors attempts=0 failures=0 paths=1",
        "POST / attempts=1 failures=1 paths=1", "POST / attempts=2 failures=1 paths=1",
        "GET /admin attempts=1 failures=0 paths=2",
        "GET /api/sensors attempts=1 failures=0 paths=2",
        "GET /dashboard attempts=0 failures=0 paths=2",
        "GET /api/sensors attempts=0 failures=0 paths=2",
    ],
    "sql_injection": [
        f"POST / field={field} indicator=SQL_SYNTAX category={category}"
        for field in ("username", "password")
        for category in ("quote", "comment", "boolean", "keyword", "delimiter")
    ],
    "brute_force": [
        f"POST / attempts={count} failures={count - 1} paths=1 activity=repeated_login"
        for count in range(10, 20)
    ],
    "honeytoken": [
        f"GET {path} attempts=0 failures=0 paths=1 view={view}"
        for path in ("/maintenance/archive", "/shutdown")
        for view in ("panel", "menu", "direct", "bookmark", "link")
    ],
    "rapid_scan": [
        f"GET /demo-page-{index} attempts=0 failures=0 paths={20 + index} activity=rapid_navigation"
        for index in range(10)
    ],
}


def main():
    with DATASET.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["source", "text", "label", "family", "origin"])
        total = 0
        for source, labels in (("shell", SHELL), ("web", WEB)):
            for label, templates in labels.items():
                for family, template in enumerate(templates):
                    samples = 1 if source == "shell" and "{}" not in template else 6
                    if source == "shell" and template.startswith("demo "):
                        samples = 6
                    for sample in range(samples):
                        if source == "web":
                            example = f"{template} client=demo{sample}"
                        elif "{}" in template:
                            example = template.format(("backup", "training", "samples", ".", "archive", "docs")[sample])
                        elif template.startswith("demo "):
                            example = f"{template} target=sample{sample}"
                        else:
                            example = template
                        writer.writerow([source, example, label, f"{source}-{label}-{family}", "SYNTHETIC"])
                        total += 1
    print(f"Wrote {total} SYNTHETIC examples to {DATASET.name}")


if __name__ == "__main__":
    main()
