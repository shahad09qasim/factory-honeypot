"""نجهز وصف الطلب حتى يفهمه مصنّف المشروع."""

from collections import defaultdict, deque
from threading import Lock
from time import monotonic

from classifier import classify_command

history = defaultdict(lambda: deque(maxlen=256))
lock = Lock()


def classify_request(ip, method, path, event_label, sql_field=""):
    with lock:
        now = monotonic()
        recent = history[ip]
        while recent and recent[0][0] <= now - 60:
            recent.popleft()
        login = method == "POST" and path == "/"
        recent.append((now, path, login, event_label == "login_failed"))
        attempts = sum(row[2] for row in recent)
        failures = sum(row[3] for row in recent)
        paths = len({row[1] for row in recent})

    # نرسل عدادات ومؤشرات للنموذج بدون بيانات الدخول.
    text = f"{method} {path[:400]} attempts={attempts} failures={failures} paths={paths}"
    if sql_field:
        text = f"{method} {path} field={sql_field} indicator=SQL_SYNTAX"
    elif event_label == "honeytoken":
        text += " view=direct"
    elif login and failures >= 10:
        text += " activity=repeated_login"
    elif method == "GET" and paths >= 20:
        text += " activity=rapid_navigation"
    return classify_command(text)
