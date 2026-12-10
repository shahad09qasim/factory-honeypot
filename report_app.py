"""Local operator report, served independently from the honeypot."""

from collections import Counter

from flask import Flask, render_template

from fingerprint import LOG, summarize

HOST = "127.0.0.1"
PORT = 5001

app = Flask(__name__)
app.config["TRUSTED_HOSTS"] = [HOST]


@app.get("/")
def detection_report():
    try:
        with LOG.open(encoding="utf-8") as log:
            profiles, skipped = summarize(log)
    except FileNotFoundError:
        profiles, skipped = {}, 0

    alerts = Counter()
    total_events = 0
    peak = 0.0
    for profile in profiles.values():
        alerts.update(profile["alerts"])
        total_events += sum(profile["behavior"].values())
        peak = max(peak, profile["peak"])

    response = app.make_response(render_template(
        "detection_report.html", alerts=alerts.most_common(),
        total_events=total_events, peak=peak, skipped=skipped, profiles=profiles,
    ))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return response


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, debug=False)
