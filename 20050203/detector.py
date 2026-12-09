import ipaddress
import os
from pathlib import Path
import re
import time
from urllib.parse import urlparse
import requests

MAX_URL_LENGTH = 500
MAX_EMAIL_LENGTH = 5000
MAX_URLS_PER_EMAIL = 5
ALLOWED_SCHEMES = {"http", "https"}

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
MAX_CACHE_ENTRIES = 1000


def _load_env_key(var_name: str = "URLHAUS_AUTH_KEY") -> str:
    """Read key from environment, falling back to local or module-adjacent .env."""
    val = os.getenv(var_name, "").strip()
    if val:
        return val

    for candidate in (Path(".env"), Path(__file__).resolve().parent / ".env"):
        if candidate.exists():
            with open(candidate, "r", encoding="utf-8-sig") as f:
                for line in f:
                    clean = line.lstrip("\ufeff").strip()
                    if clean.startswith(f"{var_name}="):
                        return clean.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _cache_put(url: str, is_malicious: bool, now: float) -> None:
    if len(_URLHAUS_CACHE) >= MAX_CACHE_ENTRIES:
        expired_keys = [k for k, (exp, _) in _URLHAUS_CACHE.items() if exp <= now]
        for k in expired_keys:
            _URLHAUS_CACHE.pop(k, None)
        if len(_URLHAUS_CACHE) >= MAX_CACHE_ENTRIES:
            oldest_key = next(iter(_URLHAUS_CACHE))
            _URLHAUS_CACHE.pop(oldest_key, None)
    _URLHAUS_CACHE[url] = (now + CACHE_TTL_SECONDS, is_malicious)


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
        _cache_put(url, is_malicious, now)
        return is_malicious
    except requests.RequestException:
        return False


def _is_valid_host(host: str) -> bool:
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    return "." in host and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    )


def analyze_url(raw_url: str) -> dict:
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")
    url = raw_url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() for ch in url):
        raise ValueError("URL cannot contain whitespace.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    host = (parsed.hostname or "").lower()
    if not _is_valid_host(host):
        raise ValueError("Invalid URL hostname.")

    score = 0
    reasons = []

    if scheme != "https":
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
    if not isinstance(email_text, str):
        raise ValueError("Email body must be a string.")
    text = email_text.strip()
    if not text:
        raise ValueError("Email body cannot be empty.")
    if len(text) > MAX_EMAIL_LENGTH:
        raise ValueError(f"Email body exceeds maximum length of {MAX_EMAIL_LENGTH} characters.")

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
        for u in urls[:MAX_URLS_PER_EMAIL]:
            try:
                link_scores.append(analyze_url(u.rstrip(".,;:!?)]}"))["score"])
            except ValueError:
                continue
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