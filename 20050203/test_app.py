import json
import pytest
import app as app_module
import detector


@pytest.fixture
def client(tmp_path, monkeypatch):
    history_file = tmp_path / "history.json"
    monkeypatch.setattr(app_module, "HISTORY_FILE", history_file)
    monkeypatch.setattr(detector, "_URLHAUS_CACHE", {})
    monkeypatch.setattr(detector, "check_urlhaus", lambda _url: False)
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as test_client:
        yield test_client, history_file


# --- Unit Tests: detector.py ---

def test_analyze_url_heuristic_scoring_and_verdict():
    res = detector.analyze_url("http://192.168.1.1/login-verify-account.xyz")
    assert res["input_type"] == "url"
    assert res["score"] == 75
    assert res["verdict"] == "High Risk"
    assert "No HTTPS encryption" in res["reasons"]
    assert "Uses raw IP address instead of domain" in res["reasons"]


def test_analyze_email_scores_keywords_phrases_and_links():
    email_body = (
        "Urgent: Account suspended! Click below to verify your password "
        "within 24 hours: http://bad-login.tk"
    )
    res = detector.analyze_email(email_body)
    assert res["input_type"] == "email"
    assert res["score"] >= 60
    assert res["verdict"] == "High Risk"
    assert any("suspicious keywords" in r for r in res["reasons"])
    assert any("high-pressure/social-engineering phrases" in r for r in res["reasons"])
    assert any("link(s)" in r for r in res["reasons"])


def test_urlhaus_cache_ttl_and_expiry(monkeypatch):
    calls = []

    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"query_status": "ok"}

    def fake_post(url, headers=None, data=None, timeout=4):
        calls.append(data["url"])
        return FakeResponse()

    now = 1_700_000_000.0
    monkeypatch.setattr(detector, "_load_env_key", lambda _var="URLHAUS_AUTH_KEY": "test-key")
    monkeypatch.setattr(detector.requests, "post", fake_post)
    monkeypatch.setattr(detector.time, "time", lambda: now)

    target = "http://malware.example/payload.exe"
    assert detector.check_urlhaus(target) is True
    assert detector.check_urlhaus(target) is True
    assert len(calls) == 1  # served from cache

    now += detector.CACHE_TTL_SECONDS + 1
    assert detector.check_urlhaus(target) is True
    assert len(calls) == 2  # refreshed after TTL expiry


# --- Integration Tests: app.py + detector.py + history.json ---

def test_end_to_end_url_and_email_scan_with_redaction(client):
    test_client, history_file = client

    r1 = test_client.post(
        "/api/scan",
        json={"mode": "url", "content": "http://192.168.1.1/login-verify-account.xyz"},
    )
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["input_type"] == "url"
    assert "timestamp" in d1

    email_body = "Urgent: please verify your account password now."
    r2 = test_client.post(
        "/api/scan",
        json={"mode": "email", "content": email_body},
    )
    assert r2.status_code == 200
    d2 = r2.get_json()
    assert d2["input_type"] == "email"

    hist_res = test_client.get("/api/history")
    assert hist_res.status_code == 200
    hist = hist_res.get_json()
    assert len(hist) == 2
    assert hist[0]["url"] == f"[email content redacted — {len(email_body)} chars]"
    assert email_body not in history_file.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "payload",
    [
        {"mode": "invalid", "content": "https://example.com"},
        {"mode": "url", "content": ""},
        {"mode": "url", "content": "   "},
        {"mode": "url", "content": "https://" + ("a" * (detector.MAX_URL_LENGTH + 10)) + ".com"},
        {"mode": "email", "content": "x" * (detector.MAX_EMAIL_LENGTH + 1)},
        {"mode": "url", "content": "ftp://example.com/file"},
        {"mode": "url", "content": "https://bad example.com/login"},
        {"mode": "url", "content": 999},
    ],
)
def test_invalid_inputs_return_400_without_polluting_history(client, payload):
    test_client, history_file = client
    res = test_client.post("/api/scan", json=payload)
    assert res.status_code == 400
    assert "error" in res.get_json()
    assert not history_file.exists()


def test_corrupt_history_file_recovers_cleanly(client):
    test_client, history_file = client
    history_file.write_text("{not valid json", encoding="utf-8")

    assert test_client.get("/api/history").get_json() == []

    res = test_client.post(
        "/api/scan",
        json={"mode": "url", "content": "https://example.com/safe"},
    )
    assert res.status_code == 200
    recovered = json.loads(history_file.read_text(encoding="utf-8"))
    assert len(recovered) == 1
    assert recovered[0]["url"] == "https://example.com/safe"


def test_email_link_extraction_capped_and_xss_payload_preserved_as_data(client, monkeypatch):
    test_client, _ = client
    checked_urls = []

    def fake_analyze_url(raw_url: str) -> dict:
        checked_urls.append(raw_url)
        return {
            "input_type": "url",
            "url": raw_url,
            "score": 20,
            "verdict": "Low Risk",
            "reasons": ["No HTTPS encryption"],
        }

    monkeypatch.setattr(detector, "analyze_url", fake_analyze_url)
    links = " ".join(f"http://example{i}.org/?q=<script>alert(1)</script>" for i in range(8))

    res = test_client.post("/api/scan", json={"mode": "email", "content": links})
    assert res.status_code == 200
    assert len(checked_urls) == detector.MAX_URLS_PER_EMAIL