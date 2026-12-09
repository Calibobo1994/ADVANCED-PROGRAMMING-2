import json
import os
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from flask import Flask, jsonify, render_template, request
from detector import MAX_EMAIL_LENGTH, MAX_URL_LENGTH, analyze_email, analyze_url

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KB max JSON request body

BASE_DIR = Path(__file__).resolve().parent
HISTORY_FILE = BASE_DIR / "history.json"
MAX_HISTORY_ITEMS = 20
_HISTORY_LOCK = threading.Lock()


def _sanitize_for_history(record: dict, original_len: int | None = None) -> dict:
    item = dict(record)
    if item.get("input_type") == "email":
        char_count = original_len if original_len is not None else len(str(item.get("url", "")))
        item["url"] = f"[email content redacted — {char_count} chars]"
    return item


def load_history():
    with _HISTORY_LOCK:
        if not HISTORY_FILE.exists():
            return []
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []


def save_record(record, original_len: int | None = None):
    sanitized = _sanitize_for_history(record, original_len=original_len)
    with _HISTORY_LOCK:
        history = []
        if HISTORY_FILE.exists():
            try:
                with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        history = loaded
            except (json.JSONDecodeError, OSError):
                history = []

        history.insert(0, sanitized)
        trimmed = history[:MAX_HISTORY_ITEMS]

        HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            dir=str(HISTORY_FILE.parent), prefix=".history_", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(trimmed, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, HISTORY_FILE)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Request payload too large."}), 413


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    mode = data.get("mode", "url")
    raw_content = data.get("content", data.get("url", ""))

    if not isinstance(mode, str) or mode not in ("url", "email"):
        return jsonify({"error": "Invalid scan mode."}), 400

    if not isinstance(raw_content, str):
        return jsonify({"error": "Content must be a string."}), 400

    content = raw_content.strip()
    max_len = MAX_EMAIL_LENGTH if mode == "email" else MAX_URL_LENGTH
    if not content or len(content) > max_len:
        return jsonify({"error": f"Provide valid input under {max_len} characters."}), 400

    try:
        result = analyze_email(content) if mode == "email" else analyze_url(content)
        result.setdefault("input_type", mode)
        result["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        save_record(result, original_len=len(content) if mode == "email" else None)
        return jsonify(result)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/history", methods=["GET"])
def history():
    return jsonify(load_history())


if __name__ == "__main__":
    app.run(debug=False)