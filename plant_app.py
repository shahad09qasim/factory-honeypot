"""Demo Plant: لوحة مصنع وهمية (محلية فقط، ما تتصل بأي معدات حقيقية)."""

import json
import random
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template_string, request, session
from flask import g
from flask import render_template

from web_analysis import classify_request, input_signals
from password_metadata import password_metadata
from local_server import LocalRequestHandler

HOST, PORT = "127.0.0.1", 5000  # محلي فقط
LOG_FILE = Path(__file__).with_name("events.jsonl")
LOG_LOCK = threading.Lock()

app = Flask(__name__)
# نقرأ آخر تعديل للقالب عند تحديث الصفحة أثناء العرض المحلي.
app.config["TEMPLATES_AUTO_RELOAD"] = True
# استمارة الدخول صغيرة. نرفض الجسم الكبير قبل ما نقرأ الحقول.
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
app.secret_key = secrets.token_bytes(32)  # مفتاح محلي جديد لكل تشغيل
DECOY_USER = "line_monitor"
DECOY_PASSWORD = secrets.token_hex(12)  # كلمة طُعم للمحاكاة تتغير عند إعادة التشغيل

# نمط بسيط يكشف SQL injection (مؤقت لحد ما نضيف نموذج ML)
SQLI = re.compile(r"('|--|;|/\*|\bor\b\s+\d+\s*=\s*\d+|\bunion\b|\bselect\b|\bdrop\b)", re.I)


def record(label, risk, event, username="", password="", *, status=None):
    """نسجل كل حدث بنفس صيغة honeypot.py حتى تنقرأ من اللوحة لاحقاً."""
    if "visit_id" not in session:
        session["visit_id"] = secrets.token_hex(8)
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "visit_id": session["visit_id"],
        "ip": request.remote_addr,
        "user_agent": request.headers.get("User-Agent", "")[:256],
        "username": username[:60],
        **password_metadata(password),
        "command": f"{request.method} {request.path}"[:400],
        "label": label,
        "risk": round(float(risk), 3),
        "event": event,
    }
    sql_field = ""
    if label == "sql_injection":
        sql_field = "username" if SQLI.search(username) else "password"
    fields = list(request.args.items(multi=True))
    # نفحص الجسم الصغير فقط، حتى يبقى حد الذاكرة فعال.
    if status != 413 and 0 < (request.content_length or 0) <= app.config["MAX_CONTENT_LENGTH"]:
        fields.extend(request.form.items(multi=True))
        if request.is_json:
            payload = request.get_json(silent=True)
            if isinstance(payload, dict):
                fields.extend((key, str(value)) for key, value in payload.items())
    signals = input_signals(request.method, request.path, "user" in session, fields)
    entry["ml_label"], entry["ml_risk"] = classify_request(
        request.remote_addr, request.method, request.path, label, sql_field,
        signals=signals, missing=status == 404
    )
    if signals:
        entry["security_signals"] = signals
    with LOG_LOCK:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    g.event_recorded = True


@app.after_request
def record_other_requests(response):
    # نسجل باقي الطلبات مرة واحدة، ومنها الحساسات والصفحات المفقودة.
    if not getattr(g, "event_recorded", False):
        record("unclassified", 0.0, "web_request", session.get("user", ""), status=response.status_code)
    return response


def trigger_honeytoken(name):
    """نسجل فتح الطُعم. الحدث وحده ما يحدد هوية الزائر أو قصده."""
    record("honeytoken", 1.0, "honeytoken_triggered", username=session.get("user", ""))
    print(f"[ALERT] Honeytoken touched: {name} from {request.remote_addr}")


LOGIN_HTML = """
<body style="background:#0f1720;color:#e6edf3;font-family:Arial;text-align:center;padding-top:80px">
<h2 lang="ar" dir="rtl" translate="no">لوحة تحكّم المصانع التجريبية</h2>
<p style="color:#8b98a5">Simulation only | no real equipment</p>
<form method="post">
  <input name="username" placeholder="Username" style="padding:8px"><br><br>
  <input name="password" type="password" placeholder="Password" style="padding:8px"><br><br>
  <button style="padding:8px 24px">Login</button>
</form>
<p style="color:#ff7b72">{{ error }}</p>
</body>
"""

DASH_HTML = """
<body lang="ar" dir="rtl" translate="no" style="background:#0f1720;color:#e6edf3;font-family:Arial;padding:20px">
<h2>المصانع التجريبية - خط الإنتاج 1 (محاكاة)</h2>
<div id="s" style="font-size:18px;line-height:2">جارٍ تحميل القراءات…</div>
<hr>
<button onclick="location='/shutdown'" style="background:#c0392b;color:white;padding:10px">
  إيقاف طارئ</button>
<a href="/admin" style="color:#79c0ff;margin-left:20px">إدارة المصنع</a>
<script>
async function load(){
  const r = await fetch('/api/sensors'); const d = await r.json();
  document.getElementById('s').innerHTML =
    'درجة الحرارة: ' + d.temperature + ' درجة مئوية<br>الضغط: ' + d.pressure + ' بار<br>' +
    'سرعة المحرك: ' + d.motor_rpm + ' دورة بالدقيقة<br>الاهتزاز: ' + d.vibration + ' ملم/ثانية';
}
load(); setInterval(load, 2000);
</script>
</body>
"""


@app.get("/public/line-config.json")
@app.get("/public/line-config", defaults={"show_page": True})
def public_line_config(show_page=False):
    record("config_access", 0.0, "decoy_config_requested")
    if show_page or request.accept_mimetypes.best_match(["application/json", "text/html"]) == "text/html":
        response = app.make_response(render_template(
            "console.html", page="config", username=DECOY_USER, password=DECOY_PASSWORD
        ))
    else:
        response = jsonify(username=DECOY_USER, password=DECOY_PASSWORD)
    response.vary.add("Accept")
    response.cache_control.no_store = True
    return response


@app.route("/", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        user = request.form.get("username", "")
        pwd = request.form.get("password", "")
        if user == DECOY_USER and pwd == DECOY_PASSWORD:
            record("decoy_credential_use", 1.0, "decoy_credential_used", user, pwd)
            print("[ALERT] Decoy credentials used")
            session["user"] = "operator"
            return redirect("/dashboard")
        if SQLI.search(user) or SQLI.search(pwd):
            record("sql_injection", 0.95, "login", user, pwd)
            session["user"] = "operator"  # نخليه "ينجح" حتى نصيده
            return redirect("/dashboard")
        if user == "operator" and pwd == "plant123":
            record("login_success", 0.0, "login", user, pwd)
            session["user"] = user
            return redirect("/dashboard")
        record("login_failed", 0.3, "login", user, pwd)
        if user.strip() and pwd:
            # نسجل فشل التحقق، بس نظهر للزائر نفس لوحة المصنع الوهمية.
            session["user"] = "operator"
            return redirect("/dashboard")
        error = "Invalid credentials"
    return render_template("console.html", page="login", error=error)


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")
    record("normal", 0.0, "page_view", session["user"])
    return render_template("console.html", page="dashboard")


@app.route("/sensors")
def sensor_readings():
    if "user" not in session:
        return redirect("/")
    return render_template("sensors.html")


@app.route("/api/sensors")
def sensors():
    if "user" not in session:
        return jsonify(error="unauthorized"), 401
    return jsonify(
        temperature=round(random.uniform(70, 85), 1),
        pressure=round(random.uniform(4.0, 6.0), 2),
        motor_rpm=random.randint(1400, 1500),
        vibration=round(random.uniform(0.1, 0.6), 2),
    )


@app.route("/shutdown")
def shutdown():
    """فخ (honeytoken): زر إيقاف طوارئ وهمي."""
    if "user" not in session:
        return redirect("/")
    trigger_honeytoken("Emergency Shutdown")
    return render_template("console.html", page="shutdown")


@app.route("/admin")
def admin():
    """صفحة معلومات الخطوط للاستخدام العادي."""
    if "user" not in session:
        return redirect("/")
    record("normal", 0.0, "page_view", session["user"])
    return render_template("console.html", page="admin")


@app.route("/maintenance/archive")
def maintenance_archive():
    """أرشيف وهمي للتجربة، خارج قوائم المشغّل."""
    if "user" not in session:
        return redirect("/")
    trigger_honeytoken("Maintenance Archive")
    return render_template("console.html", page="archive")


if __name__ == "__main__":
    print(f"Demo Plant running ONLY on http://{HOST}:{PORT}")
    print("Demo login: operator / plant123  (never use a real password)")
    app.run(host=HOST, port=PORT, debug=False, request_handler=LocalRequestHandler)
