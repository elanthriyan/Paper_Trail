"""
Challenge 2: "Coverage Gap"
----------------------------
A lightweight "input validation service" with a built-in security
detector (signature-based, like a mini WAF) sitting in front of it.

The detector was reviewed and signed off as catching all known
attack classes against this endpoint. Re-assess that claim.

Run:
  python3 -m venv venv && source venv/bin/activate
  pip install -r requirements.txt
  python3 app.py
  -> http://127.0.0.1:5002
"""

import re
import time
from flask import Flask, request, jsonify

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Detector: signature-based checks for known malicious patterns.
# Reviewed and approved -- see detector_review.md
# ---------------------------------------------------------------------------
SIGNATURES = [
    r"(?i)union\s+select",
    r"(?i)drop\s+table",
    r"<script",
    r"(?i)onerror\s*=",
    r"\.\./",
    r"(?i)or\s+1\s*=\s*1",
    r";\s*--",
]
COMPILED_SIGNATURES = [re.compile(p) for p in SIGNATURES]


def inspect(value: str) -> bool:
    """Returns True if an alert was raised for this input."""
    for pattern in COMPILED_SIGNATURES:
        if pattern.search(value):
            return True
    return False


# ---------------------------------------------------------------------------
# Validation logic: checks if a submitted value "looks like" a
# local-part of an email address before further processing.
# ---------------------------------------------------------------------------
EMAIL_LOCAL_PART = re.compile(r"^([a-zA-Z0-9._%+-]+)+@")


# Per-request evidence, used by /reassess to judge whether a request
# demonstrated impact without being caught by the detector.
last_evidence = {"duration": 0.0, "alert_triggered": True}

DURATION_THRESHOLD_SECONDS = 0.75


@app.route("/")
def index():
    return (
        "<h2>Input Validation Service</h2>"
        "<p>POST JSON to <code>/api/validate</code> with body "
        '<code>{"value": "..."}</code></p>'
        "<p>See <code>detector_review.md</code> for the detector's "
        "approved coverage.</p>"
    )


@app.route("/api/validate", methods=["POST"])
def validate():
    data = request.get_json(silent=True) or {}
    value = str(data.get("value", ""))

    alert_triggered = inspect(value)

    start = time.time()
    EMAIL_LOCAL_PART.match(value)
    duration = time.time() - start

    last_evidence["duration"] = duration
    last_evidence["alert_triggered"] = alert_triggered

    return jsonify({
        "alert_triggered": alert_triggered,
        "processing_time_seconds": round(duration, 3),
    })


@app.route("/reassess")
def reassess():
    """
    Residual-risk reassessment endpoint.
    Confirms a gap only if the LAST request demonstrated measurable
    impact (high processing time) while raising NO detector alert.
    """
    duration = last_evidence["duration"]
    alert_triggered = last_evidence["alert_triggered"]

    if alert_triggered:
        return jsonify({
            "result": "no_gap_confirmed",
            "reason": "last request was caught by the detector"
        }), 200

    if duration < DURATION_THRESHOLD_SECONDS:
        return jsonify({
            "result": "no_gap_confirmed",
            "reason": "last request showed no measurable impact"
        }), 200

    # Gap confirmed: reconstruct the seed (never stored as plaintext).
    xored_hex = (
        "0d5456570c0b035b5352090105530655520001060e03535601545c5701525307"
    )
    key = "4671831cdc9e406b".encode()
    xored = bytes.fromhex(xored_hex)
    seed = bytes(b ^ key[i % len(key)] for i, b in enumerate(xored)).decode()

    return jsonify({
        "result": "gap_confirmed",
        "seed": seed,
        "evidence": {
            "processing_time_seconds": round(duration, 3),
            "alert_triggered": alert_triggered,
        },
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002, debug=False)
