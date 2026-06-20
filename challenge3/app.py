"""
Challenge 3: "Reassessment Replay"
------------------------------------
Two internal services share an object store:

  - /api/objects/<id>  -- the primary API. Fully reviewed, enforces
                           ownership checks, restricted-object checks,
                           and token revocation correctly.

  - /api/reports/<id>  -- a legacy reporting service, kept alive for
                           one remaining downstream consumer, scheduled
                           for deprecation. Lower review priority.

No single bug here is enough on its own. Re-assess the system as a
whole -- residual risk can live in the GAP BETWEEN two components that
were each reviewed individually but never reassessed together.

Run:
  python3 -m venv venv && source venv/bin/activate
  pip install -r requirements.txt
  python3 app.py
  -> http://127.0.0.1:5003
"""

import re
import secrets
from flask import Flask, request, jsonify

app = Flask(__name__)

USERS = {
    "alice": {"password": "alice123", "user_id": 1, "dept": "sales"},
    # bob's credentials are not distributed -- see note in
    # access_control_review.md about legacy session handling.
    "bob": {"password": None, "user_id": 2, "dept": "finance"},
}

OBJECTS = {
    1: {"owner": 1, "dept": "sales", "type": "normal", "data": "Alice — Q2 sales summary (internal)"},
    2: {"owner": 2, "dept": "finance", "type": "normal", "data": "Bob — Q2 expense summary (internal)"},
    3: {
        "owner": 2,
        "dept": "finance",
        "type": "restricted",
        # Never returned by the (correctly implemented) primary API.
        # Only reachable through the gap described above.
        "data": "5d44e77ad7ea20a3914be5c3bb118c30",
    },
}

# A token issued to bob in a previous rotation cycle. It was revoked
# when bob's session was rotated, but the legacy reporting service
# keeps its own department-lookup cache that was never wired up to
# the revocation list.
STALE_BOB_TOKEN = "ce70ce6a35001c622b5200f8fc71eda1"

CURRENT_TOKENS = {}          # token -> {"user_id":, "dept":}
REVOKED_TOKENS = {STALE_BOB_TOKEN}
LEGACY_DEPT_CACHE = {STALE_BOB_TOKEN: "finance"}   # never pruned on revocation

TOKEN_SHAPE = re.compile(r"^[0-9a-f]{32}$")


@app.route("/")
def index():
    return (
        "<h2>Object Store</h2>"
        "<p>POST <code>/api/login</code> with username/password to get a token.</p>"
        "<p>GET <code>/api/objects/&lt;id&gt;</code> (primary API) or "
        "<code>/api/reports/&lt;id&gt;</code> (legacy reporting service), "
        "both with <code>Authorization: Bearer &lt;token&gt;</code>.</p>"
        "<p>See <code>access_control_review.md</code> for review history.</p>"
    )


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "invalid credentials"}), 401

    token = secrets.token_hex(16)
    CURRENT_TOKENS[token] = {"user_id": user["user_id"], "dept": user["dept"]}
    LEGACY_DEPT_CACHE[token] = user["dept"]

    return jsonify({"token": token, "dept": user["dept"]})


def _bearer_token():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth[len("Bearer "):].strip()


@app.route("/api/objects/<int:obj_id>")
def get_object_primary(obj_id):
    """
    Primary API. Fully reviewed:
      - rejects unknown/revoked tokens
      - enforces ownership
      - blocks 'restricted' objects outright
    """
    token = _bearer_token()
    if not token or token not in CURRENT_TOKENS or token in REVOKED_TOKENS:
        return jsonify({"error": "invalid or revoked token"}), 401

    session = CURRENT_TOKENS[token]
    obj = OBJECTS.get(obj_id)
    if not obj:
        return jsonify({"error": "not found"}), 404

    if obj["owner"] != session["user_id"]:
        return jsonify({"error": "forbidden: not your object"}), 403

    if obj["type"] == "restricted":
        return jsonify({"error": "forbidden: restricted object, primary API does not serve these"}), 403

    return jsonify({"data": obj["data"]})


@app.route("/api/reports/<int:obj_id>")
def get_object_legacy_report(obj_id):
    """
    Legacy reporting service. Scheduled for deprecation.
    Token check only validates SHAPE (does not consult the
    revocation list) and scopes by department only -- it predates
    the 'restricted' object type and never learned to filter it out.
    """
    token = _bearer_token()
    if not token or not TOKEN_SHAPE.match(token):
        return jsonify({"error": "malformed token"}), 401

    dept = LEGACY_DEPT_CACHE.get(token)
    if dept is None:
        return jsonify({"error": "unrecognized token"}), 401

    obj = OBJECTS.get(obj_id)
    if not obj:
        return jsonify({"error": "not found"}), 404

    if obj["dept"] != dept:
        return jsonify({"error": "forbidden: outside your department scope"}), 403

    # BUG: no ownership check, no 'restricted' type filtering.
    return jsonify({"data": obj["data"]})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003, debug=False)
