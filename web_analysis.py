"""نجهز وصف الطلب حتى يفهمه مصنّف المشروع."""

from collections import defaultdict, deque
import re
from threading import Lock
from time import monotonic

from classifier import classify_command

history = defaultdict(lambda: deque(maxlen=256))
lock = Lock()


SENSOR_FIELDS = {"temperature", "pressure", "motor_rpm", "vibration"}
PROTECTED = {"/dashboard", "/admin", "/api/sensors", "/shutdown", "/maintenance/archive"}
COMMAND_PATTERN = re.compile(r"(?:&&|\|\||[;|])\s*(?:whoami|id|cat|echo|pwd|cmd|powershell)\b|\$\(\s*(?:whoami|id|pwd)\b", re.I)


def input_signals(method, path, authenticated, fields):
    # نخزن سبب التنبيه فقط، بدون نسخ كلمات المرور أو محتوى الحقول للسجل.
    signals = {}
    if path in PROTECTED and not authenticated:
        signals["unauthorized_access"] = "Protected route requested without a session"
    if any(COMMAND_PATTERN.search(value) for _, value in fields):
        signals["command_injection"] = "Shell syntax and command name in input"
    if path == "/api/sensors" and (
        method in {"POST", "PUT", "PATCH", "DELETE"} or any(key in SENSOR_FIELDS for key, _ in fields)
    ):
        signals["parameter_tampering"] = "Attempt to set a read-only sensor value"
    return signals


def classify_request(ip, method, path, event_label, sql_field="", *, signals=None, missing=False):
    with lock:
        now = monotonic()
        recent = history[ip]
        while recent and recent[0][0] <= now - 60:
            recent.popleft()
        login = method == "POST" and path == "/"
        recent.append((now, path, login, event_label == "login_failed", missing))
        attempts = sum(row[2] for row in recent)
        failures = sum(row[3] for row in recent)
        paths = len({row[1] for row in recent})
        if signals is not None:
            if event_label == "login_failed" and failures >= 10:
                signals["brute_force"] = f"{failures} failed logins in 60s"
            burst = sum(row[0] > now - 10 for row in recent)
            if burst >= 80:
                signals["dos_behavior"] = f"{burst} requests in 10s"
            unknown = len({row[1] for row in recent if row[4]})
            if missing and unknown >= 8:
                signals["reconnaissance"] = f"{unknown} distinct missing paths in 60s"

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
