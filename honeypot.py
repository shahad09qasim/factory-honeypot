"""Chameleon Mini: local-only, simulated TCP honeypot (Python 3.11)."""
# نقلّد جلسة أوامر محلية ونكتب نتيجتها بالسجل. النصوص تبقى داخل المحاكاة.

import json
from password_metadata import password_metadata
import socket
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

# السيرفر يستقبل اتصالات من نفس اللابتوب فقط.
HOST = "127.0.0.1"
PORT = 2323
LOG_FILE = Path(__file__).with_name("events.jsonl")
LOG_LOCK = threading.Lock()
LOGIN_LOCK = threading.Lock()
FAILED_LOGINS = defaultdict(deque)
BLOCKED_UNTIL = {}
WINDOW_SECONDS = 60
MAX_FAILURES = 3
BLOCK_SECONDS = 30

# هاي ملفات وهمية مكتوبة داخل الكود، ما نقرا ملفات ويندوز الحقيقية.
FAKE_DIRS = {
    "/home/student": ["readme.txt", "notes.txt", "backup"],
    "/home/student/backup": ["old_config.txt", "sample_log.txt"],
    "/etc": ["passwd", "hostname"],
}
FAKE_FILES = {
    "/home/student/readme.txt": "Welcome to training-server (demo only).",
    "/home/student/notes.txt": "This is a fake training environment.",
    "/home/student/backup/old_config.txt": "mode=demo\npassword=NOT_A_REAL_SECRET",
    "/home/student/backup/sample_log.txt": "2026-01-01 test login completed",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nstudent:x:1000:1000:Demo:/home/student:/bin/bash",
    "/etc/hostname": "training-server",
}


def log_event(ip, username="", password="", command="", label="", risk=0.0, event=""):
    """نضيف حدث بملف JSONL؛ كل سطر معلومة مستقلة."""
    record = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ip": ip,
        "username": username[:60],
        **password_metadata(password),
        "command": command[:400],
        "label": label,
        "risk": round(float(risk), 3),
        "event": event,
    }
    with LOG_LOCK:
        with LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")


def reply(conn, message):
    """نرسل نصاً وهمياً فقط؛ ما نشغل أي أمر بالجهاز."""
    conn.sendall((message + "\n").encode("utf-8"))


def read_line(reader):
    """نقرأ سطر واحد مع حد أقصى لحجم الإدخال."""
    raw = reader.readline(401)
    if not raw:
        return None
    return raw.rstrip("\r\n")[:400]


def join_fake_path(current, target):
    """نغيّر المسار الوهمي فقط، بدون التعامل ويا القرص الحقيقي."""
    if target.startswith("/"):
        parts = []
    else:
        parts = [p for p in current.split("/") if p]
    for part in target.split("/"):
        if part == ".." and parts:
            parts.pop()
        elif part not in ("", ".", ".."):
            parts.append(part)
    return "/" + "/".join(parts)


def classify(command):
    """بعد إضافة classifier.py راح يستخدم ML تلقائياً."""
    try:
        from classifier import classify_command
    except ImportError:
        return "pending_ml", 0.0
    label, risk = classify_command(command)
    return str(label), max(0.0, min(1.0, float(risk)))


def fake_command(command, cwd, extra_decoys=False):
    """نقلّد Linux بأجوبة محفوظة؛ لا يوجد تنفيذ أوامر حقيقية."""
    parts = command.strip().split(maxsplit=1)
    if not parts:
        return "", cwd
    cmd = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd == "help":
        return "Commands: help, ls, pwd, cd, whoami, id, uname, cat, hostname, exit", cwd
    if cmd in ("ls", "dir"):
        target = join_fake_path(cwd, arg) if arg and not arg.startswith("-") else cwd
        names = FAKE_DIRS.get(target)
        if names is None:
            return "ls: cannot access: No such directory", cwd
        if extra_decoys and target == "/home/student":
            names = names + ["archive_2025.tar.gz", "finance_preview.csv"]
        return "  ".join(names), cwd
    if cmd == "pwd":
        return cwd, cwd
    if cmd == "cd":
        target = join_fake_path(cwd, arg or "/home/student")
        return ("", target) if target in FAKE_DIRS else ("cd: no such directory", cwd)
    if cmd == "whoami":
        return "student", cwd
    if cmd == "id":
        return "uid=1000(student) gid=1000(student) groups=1000(student)", cwd
    if cmd == "uname":
        return "Linux training-server 5.15.0-demo x86_64 GNU/Linux", cwd
    if cmd == "hostname":
        return "training-server", cwd
    if cmd == "cat":
        target = join_fake_path(cwd, arg)
        return FAKE_FILES.get(target, "cat: file not found (simulated)"), cwd
    return f"{cmd}: command not found (simulated)", cwd


def register_failure(ip):
    """نعد محاولات الدخول الفاشلة لنفس IP خلال دقيقة."""
    now = time.monotonic()
    with LOGIN_LOCK:
        attempts = FAILED_LOGINS[ip]
        while attempts and now - attempts[0] > WINDOW_SECONDS:
            attempts.popleft()
        attempts.append(now)
        if len(attempts) >= MAX_FAILURES:
            BLOCKED_UNTIL[ip] = now + BLOCK_SECONDS
            return True
    return False


def is_blocked(ip):
    with LOGIN_LOCK:
        return time.monotonic() < BLOCKED_UNTIL.get(ip, 0)


def handle_client(conn, ip):
    """كل اتصال إله thread، بس كله ضمن 127.0.0.1."""
    with conn:
        conn.settimeout(90)
        try:
            with conn.makefile("r", encoding="utf-8", errors="replace") as reader:
                reply(conn, "Chameleon local training server (SIMULATION ONLY)")
                if is_blocked(ip):
                    reply(conn, "Too many failed logins. Try again later.")
                    log_event(ip, label="brute_force", event="blocked_ip")
                    return

                # بيانات دخول تجريبية؛ كل المحاولات تنسجل.
                authenticated = False
                username = ""
                for _ in range(MAX_FAILURES):
                    reply(conn, "Username:")
                    username = read_line(reader)
                    if username is None:
                        return
                    reply(conn, "Password:")
                    password = read_line(reader)
                    if password is None:
                        return
                    authenticated = username == "student" and password == "demo123"
                    log_event(
                        ip, username, password, label="login_success" if authenticated else "login_failed",
                        event="login",
                    )
                    if authenticated:
                        break
                    if register_failure(ip):
                        log_event(ip, username, event="brute_force", label="brute_force")
                        reply(conn, "Too many failed logins. Session locked temporarily.")
                        return
                    reply(conn, "Login incorrect (fake server).")
                if not authenticated:
                    return

                reply(conn, "Welcome student! This is a FAKE Linux shell.")
                cwd = "/home/student"
                high_risk_count = 0
                show_decoys = False
                while True:
                    reply(conn, f"student@chameleon:{cwd}$")
                    command = read_line(reader)
                    if command is None:
                        return
                    if not command.strip():
                        continue
                    if command.strip().lower() in ("exit", "logout"):
                        log_event(ip, username=username, command=command, label="normal", event="command")
                        reply(conn, "Bye from fake server.")
                        return

                    label, risk = classify(command)
                    log_event(ip, username=username, command=command, label=label, risk=risk, event="command")

                    # استجابة تتكيّف بعد إضافة نموذج ML بالمرحلة القادمة.
                    if label == "recon" and risk >= 0.55:
                        show_decoys = True
                    if risk >= 0.65:
                        time.sleep(0.7)  # تأخير محدود وآمن، مو تعليق دائم.
                    if risk >= 0.9 and label in ("destructive", "malware_download"):
                        high_risk_count += 1
                        reply(conn, "Operation denied by simulated security policy.")
                        if high_risk_count >= 2:
                            reply(conn, "Session closed (simulated high risk).")
                            return
                        continue

                    output, cwd = fake_command(command, cwd, show_decoys)
                    if output:
                        reply(conn, output)
        except (OSError, UnicodeError):
            # انقطاع الاتصال ما يوقف باقي السيرفر.
            pass


def demo_client():
    """اختبار تلقائي من نفس الكمبيوتر؛ ما يتصل بأي موقع خارجي."""
    try:
        with socket.create_connection((HOST, PORT), timeout=5) as conn:
            with conn.makefile("r", encoding="utf-8") as reader:
                def show_until(ending):
                    while True:
                        line = reader.readline()
                        if not line:
                            return
                        print(line.rstrip())
                        if line.strip().endswith(ending):
                            return

                show_until("Username:")
                conn.sendall(b"student\n")
                show_until("Password:")
                conn.sendall(b"demo123\n")
                show_until("$")
                for command in ("whoami", "ls", "cat /etc/passwd", "exit"):
                    print("> TEST:", command)
                    conn.sendall((command + "\n").encode())
                    show_until("Bye from fake server." if command == "exit" else "$")
    except OSError as error:
        print("Connection failed. Run 'python honeypot.py' in another terminal first.")
        print("Details:", error)


def run_server():
    """نفتح منفذ محلي فقط ونستقبل أكثر من جلسة باستخدام threading."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(8)
        print(f"Chameleon running ONLY on {HOST}:{PORT}")
        print("Demo login: student / demo123  (never use a real password)")
        print("Stop with Ctrl+C")
        try:
            while True:
                conn, address = server.accept()
                threading.Thread(target=handle_client, args=(conn, address[0]), daemon=True).start()
        except KeyboardInterrupt:
            print("\nServer stopped.")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--demo":
        demo_client()
    else:
        run_server()
