import json
import os
from datetime import datetime
from flask import Flask, jsonify, render_template, request
from detector import analyze_email, analyze_url

app = Flask(__name__)
HISTORY_FILE = "history.json"


def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def save_record(record):
    history = load_history()
    history.insert(0, record)
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history[:20], f, indent=2)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "url")
    content = str(data.get("content", data.get("url", ""))).strip()

    if mode not in ("url", "email"):
        return jsonify({"error": "Invalid scan mode."}), 400

    max_len = 5000 if mode == "email" else 500
    if not content or len(content) > max_len:
        return jsonify({"error": f"Provide valid input under {max_len} characters."}), 400

    try:
        result = analyze_email(content) if mode == "email" else analyze_url(content)
        result.setdefault("input_type", mode)
        result["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        save_record(result)
        return jsonify(result)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/history", methods=["GET"])
def history():
    return jsonify(load_history())


if __name__ == "__main__":
    app.run(debug=False)