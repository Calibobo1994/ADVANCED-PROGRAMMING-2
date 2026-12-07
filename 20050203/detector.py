import os
import re
import time
from urllib.parse import urlparse
import requests

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account",
    "bank", "urgent", "confirm", "password", "suspend"
}
RISKY_TLDS = {".tk", ".ml", ".ga", ".cf", ".xyz", ".top"}
URGENT_PHRASES = {
    "act now", "account suspended", "within 24 hours", "final notice",
    "wire transfer", "gift card", "reset your password", "click below"
}

# Cache structure: { url: (expires_at_timestamp, is_malicious_bool) }
_URLHAUS_CACHE: dict[str, tuple[float, bool]] = {}
CACHE_TTL_SECONDS = 600  # 10 minutes


def _load_env_key(var_name: str = "URLHAUS_AUTH_KEY") -> str:
    """Read key from environment, falling back to local .env if present."""
    val = os.getenv(var_name, "").strip()
    if val:
        return val
    env_path = ".env"
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith(f"{var_name}="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def check_urlhaus(url: str) -> bool:
    now = time.time()

    cached = _URLHAUS_CACHE.get(url)
    if cached and cached[0] > now:
        return cached[1]

    auth_key = _load_env_key("URLHAUS_AUTH_KEY")
    if not auth_key:
        return False

    try:
        res = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            headers={"Auth-Key": auth_key},
            data={"url": url},
            timeout=4,
        )
        if res.status_code == 429 or res.status_code >= 500:
            return False
        res.raise_for_status()

        is_malicious = res.json().get("query_status") == "ok"
        _URLHAUS_CACHE[url] = (now + CACHE_TTL_SECONDS, is_malicious)
        return is_malicious
    except requests.RequestException:
        return False


def analyze_url(raw_url: str) -> dict:
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Invalid URL.")

    score = 0
    reasons = []

    if parsed.scheme != "https":
        score += 20
        reasons.append("No HTTPS encryption")

    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        score += 35
        reasons.append("Uses raw IP address instead of domain")

    if "@" in url:
        score += 25
        reasons.append("Contains '@' redirect trick")

    if len(url) > 75:
        score += 15
        reasons.append("Unusually long URL")

    if any(host.endswith(tld) for tld in RISKY_TLDS):
        score += 20
        reasons.append("High-risk top-level domain")

    if any(word in url.lower() for word in SUSPICIOUS_WORDS):
        score += 20
        reasons.append("Contains urgent/credential phishing keywords")

    if check_urlhaus(url):
        score += 50
        reasons.append("Flagged in URLhaus malware/phishing database")

    score = min(score, 100)
    verdict = "High Risk" if score >= 60 else "Medium Risk" if score >= 30 else "Low Risk"
    return {
        "input_type": "url",
        "url": url,
        "score": score,
        "verdict": verdict,
        "reasons": reasons or ["No suspicious indicators found"]
    }


def analyze_email(email_text: str) -> dict:
    text = (email_text or "").strip()
    if not text:
        raise ValueError("Email body cannot be empty.")

    lower_text = text.lower()
    score = 0
    reasons = []

    found_words = sorted({
        w for w in SUSPICIOUS_WORDS
        if re.search(rf"\b{re.escape(w)}\b", lower_text)
    })
    if found_words:
        score += min(len(found_words) * 10, 30)
        reasons.append(f"Contains suspicious keywords: {', '.join(found_words)}")

    found_phrases = sorted({p for p in URGENT_PHRASES if p in lower_text})
    if found_phrases:
        score += min(len(found_phrases) * 20, 40)
        reasons.append(f"Uses high-pressure/social-engineering phrases: {', '.join(found_phrases)}")

    urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text)
    if urls:
        link_scores = []
        for u in urls[:5]:
            try:
                link_scores.append(analyze_url(u)["score"])
            except ValueError:
                pass
        if link_scores:
            max_link_score = max(link_scores)
            score += int(max_link_score * 0.5)
            reasons.append(f"Contains {len(urls)} link(s) (highest link risk: {max_link_score}/100)")

    score = min(score, 100)
    verdict = "High Risk" if score >= 60 else "Medium Risk" if score >= 30 else "Low Risk"
    return {
        "input_type": "email",
        "url": text[:80] + ("..." if len(text) > 80 else ""),
        "score": score,
        "verdict": verdict,
        "reasons": reasons or ["No suspicious email indicators found"]
    }


if __name__ == "__main__":
    print(analyze_url("http://192.168.1.1/login-verify-account.xyz"))
    print(analyze_email("Urgent: Account suspended! Click below to verify your password within 24 hours: http://bad-login.tk"))