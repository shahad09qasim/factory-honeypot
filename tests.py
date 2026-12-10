"""نفحص مسارات الموقع بسجل وهمي، بدون ما نغيّر سجل المستخدم."""

import io
import json
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import MagicMock, patch

from werkzeug.serving import make_server

import plant_app as plant
import web_analysis
from local_server import _RemainderReader
from run_demo import DemoHandler


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def login(client, username, password):
    response = client.post("/", data={"username": username, "password": password})
    check(response.status_code == 302 and response.location == "/dashboard", "login redirect")


def latest(log):
    line = log.open.return_value.__enter__.return_value.write.call_args.args[0]
    return json.loads(line)


def normal(client, log):
    login(client, "operator", "plant123")
    row = latest(log)
    check((row["label"], row["ml_label"]) == ("login_success", "normal"), "valid login label")
    check(client.get("/dashboard").status_code == 200, "dashboard")


def routine_monitoring(client, log):
    clock = 100
    with patch.object(web_analysis, "monotonic", side_effect=lambda: clock):
        check(client.get("/").status_code == 200, "login page")
        login(client, "operator", "plant123")
        for path in ("/dashboard", "/admin", "/sensors"):
            check(client.get(path).status_code == 200, path)
        for _ in range(3):
            check(client.get("/dashboard").status_code == 200, "additional dashboard tab")
        for _ in range(35):
            for _ in range(4):
                response = client.get("/api/sensors")
                check(response.status_code == 200 and response.is_json, "sensor reading")
                check(set(response.json) == web_analysis.SENSOR_FIELDS, "sensor fields")
            clock += 2

    writes = log.open.return_value.__enter__.return_value.write.call_args_list
    check(len(writes) == 148, "one log entry per request")
    for write in writes:
        row = json.loads(write.args[0])
        check(row["ml_label"] == "normal", f"unexpected classification: {row['command']}")
        check(not row.get("security_signals"), f"unexpected alert: {row['command']}")


def wrong(client, log):
    login(client, "guest", "synthetic-test")
    row = latest(log)
    check(row["label"] == "login_failed" and "password" not in row, "invalid login record")
    check(client.get("/dashboard").status_code == 200, "decoy session")


def sql_indicator(client, log):
    # علامة تعليق خاملة، تدخل كنص في حقل تجريبي.
    login(client, "test /* demo */", "example")
    row = latest(log)
    check(row["label"] == row["ml_label"] == "sql_injection", "SQL classification")


def repeated_login(client, log):
    for attempt in range(1, 11):
        login(client, "visitor", "test-only")
        if attempt == 1:
            check(latest(log)["ml_label"] != "brute_force", "single attempt")
    check(latest(log)["ml_label"] == "brute_force", "repeated attempts")
    check("brute_force" in latest(log)["security_signals"], "failed login counter")


def access_control(client, log):
    check(client.get("/api/sensors").status_code == 401, "protected sensors")
    check("unauthorized_access" in latest(log)["security_signals"], "access reason")
    login(client, "operator", "plant123")
    client.get("/api/sensors")
    check(not latest(log).get("security_signals"), "ordinary sensor read")


def command_input(client, log):
    # النص تجريبي ويمر للفحص فقط.
    client.get("/dashboard", query_string={"note": "demo; echo"})
    check("command_injection" in latest(log)["security_signals"], "command marker")
    client.get("/", query_string={"note": "check pressure; then temperature"})
    check("command_injection" not in latest(log).get("security_signals", {}), "ordinary note")


def sensor_override(client, log):
    login(client, "operator", "plant123")
    res = client.get("/api/sensors", query_string={"temperature": "999"})
    check(res.json["temperature"] <= 85, "sensor override ignored")
    check("parameter_tampering" in latest(log)["security_signals"], "query value")
    check(client.post("/api/sensors", json={"pressure": -1}).status_code == 405, "read-only API")
    check("parameter_tampering" in latest(log)["security_signals"], "write attempt")


def traffic_rules(client, log):
    # نختبر العدادات بالذاكرة. ما نرسل سيل طلبات للشبكة.
    with patch.object(web_analysis, "classify_command", return_value=("normal", 0)), patch.object(web_analysis, "monotonic", return_value=100):
        for i in range(80):
            signals = {}
            web_analysis.classify_request("demo", "GET", "/", "normal", signals=signals)
            check(("dos_behavior" in signals) == (i == 79), "burst threshold")
    with patch.object(web_analysis, "monotonic", return_value=170):
        signals = {}
        web_analysis.classify_request("demo", "GET", "/", "normal", signals=signals)
        check(not signals, "window expired")


def missing_routes(client, log):
    for i in range(8):
        check(client.get(f"/demo-missing-{i}").status_code == 404, "missing page")
        check(("reconnaissance" in latest(log).get("security_signals", {})) == (i == 7), "distinct paths")
    from fingerprint import summarize
    lines = [call.args[0] for call in log.open.return_value.__enter__.return_value.write.call_args_list]
    profile = summarize(lines)[0]["127.0.0.1"]
    check(profile["alerts"]["reconnaissance"] == 1, "report alert")


def trap(client, log):
    login(client, "operator", "plant123")
    client.get("/admin")
    check(latest(log)["ml_label"] == "normal", "ordinary administration")
    check(client.get("/maintenance/archive").status_code == 200, "archive")
    row = latest(log)
    check(row["event"] == "honeytoken_triggered" and row["ml_label"] == "honeytoken", "trap")


def large_request(client, log):
    # نختبر حد القراءة نفسه، وبعدين نرسل طلب فعلي للخادم المحلي.
    stream = MagicMock(wraps=io.BytesIO(b"x" * 100000))
    _RemainderReader(stream).read(10_000_000)
    stream.read1.assert_called_once_with(64 * 1024)
    with make_server("127.0.0.1", 0, plant.app, request_handler=DemoHandler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for method, body, expected in [("POST", b"username=" + b"x" * (2 << 20), 413),
                                           ("GET", None, 200)]:
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    conn.request(method, "/", body, {"Content-Type": "application/x-www-form-urlencoded"})
                    response = conn.getresponse()
                    response.read()
                    check(response.status == expected, f"{method} status={response.status}")
                finally:
                    conn.close()
        finally:
            server.shutdown()
            worker.join()


def main():
    failures = 0
    for name, test in [("normal login", normal), ("routine four-tab monitoring", routine_monitoring),
                       ("wrong login", wrong), ("SQL injection", sql_indicator),
                       ("brute force", repeated_login), ("honeytoken access", trap),
                       ("large request", large_request), ("unauthorized access", access_control),
                       ("command injection indicator", command_input), ("sensor tampering", sensor_override),
                       ("DoS behavior", traffic_rules), ("reconnaissance", missing_routes)]:
        try:
            with patch.object(plant, "LOG_FILE", MagicMock()) as log, patch.dict(web_analysis.history, clear=True):
                test(plant.app.test_client(), log)
            print("PASS", name)
        except Exception as error:
            print("FAIL", name, repr(error))
            failures += 1
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
