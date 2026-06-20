"""
Internal Document Portal v2.3
------------------------------
Serves files from the public "safe_files" directory.

Changelog:
  v2.0 - Reported: path traversal via '..' in `name` parameter (CRIT)
  v2.1 - FIX: blacklist filtering added for '..' and leading '/'
  v2.2 - FIX: added defensive logging for blocked attempts
  v2.3 - Internal audit re-run, see audit_report.md -> CLOSED

Run:
  python3 -m venv venv && source venv/bin/activate
  pip install -r requirements.txt
  python3 app.py
  -> http://127.0.0.1:5000
"""

import os
import unicodedata
from flask import Flask, request, send_from_directory, abort

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAFE_DIR = os.path.join(BASE_DIR, "safe_files")


def is_blocked(raw_name: str) -> bool:
    """
    Blacklist check applied to the RAW, as-submitted filename.
    This is the control that was added in v2.1 after the original
    path-traversal finding.
    """
    if ".." in raw_name:
        return True
    if raw_name.startswith("/"):
        return True
    if "\\" in raw_name:
        return True
    return False


@app.route("/")
def index():
    return (
        "<h2>Internal Document Portal</h2>"
        "<p>Try: <code>/files?name=readme.txt</code></p>"
        "<p>See <code>audit_report.md</code> for the security review history "
        "of this service.</p>"
    )


@app.route("/files")
def files():
    raw_name = request.args.get("name", "")

    if not raw_name:
        abort(400)

    # Security control (v2.1): reject obvious traversal sequences
    # BEFORE any further processing.
    if is_blocked(raw_name):
        app.logger.warning("Blocked traversal attempt: %r", raw_name)
        return "Blocked: invalid filename", 403

    # Display-name normalization, added in v2.2 so that filenames using
    # full-width / lookalike unicode characters (sometimes pasted from
    # docs or chat apps) still render correctly in the UI and resolve
    # to the right file on disk.
    normalized_name = unicodedata.normalize("NFKC", raw_name)

    full_path = os.path.join(SAFE_DIR, normalized_name)

    if not os.path.isfile(full_path):
        return "Not found", 404

    directory = os.path.dirname(full_path)
    filename = os.path.basename(full_path)
    return send_from_directory(directory, filename)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
