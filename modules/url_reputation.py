"""URL reputation checks using the OpenPhish community feed."""
import time
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit
import requests

OPENPHISH_FEED = "https://openphish.com/feed.txt"

def normalize_url(url):
    value = (url or "").strip().strip("<>()[]{}.,;!\"'\u2019")
    if not value: return ""
    if "://" not in value: value = "http://" + value
    try:
        parts = urlsplit(value)
        if not parts.hostname: return ""
        host = parts.hostname.lower()
        if parts.port: host += f":{parts.port}"
        return urlunsplit((parts.scheme.lower(), host, parts.path or "/", parts.query, ""))
    except ValueError: return ""

@lru_cache(maxsize=2)
def _feed_for_bucket(bucket):
    try:
        r = requests.get(OPENPHISH_FEED, timeout=12, headers={"User-Agent":"ScamShield/1.0 URL reputation checker"})
        r.raise_for_status()
        return {normalize_url(x) for x in r.text.splitlines() if x.strip()}
    except requests.RequestException:
        return None

def check_url(url, phishtank_key=""):
    normalized = normalize_url(url)
    if not normalized: return {"status":"unavailable", "source":"", "detail":"Could not parse URL"}
    feed = _feed_for_bucket(int(time.time() // 1800))
    if feed is None: return {"status":"unavailable", "source":"OpenPhish", "detail":"Threat feed could not be reached"}
    if normalized in feed: return {"status":"known_malicious", "source":"OpenPhish", "detail":"Exact URL found in phishing feed"}
    if phishtank_key:
        try:
            response = requests.post("https://checkurl.phishtank.com/checkurl/", data={"url":normalized,"format":"json","app_key":phishtank_key}, timeout=12, headers={"User-Agent":"ScamShield/1.0"})
            response.raise_for_status(); data=response.json().get("results", {})
            if data.get("in_database") and data.get("valid"): return {"status":"known_malicious", "source":"PhishTank", "detail":"Listed as a valid phishing URL"}
            if data.get("in_database"): return {"status":"listed_unverified", "source":"PhishTank", "detail":"Listed but not currently verified"}
        except (requests.RequestException, ValueError):
            pass
    return {"status":"no_match", "source":"OpenPhish" + (" + PhishTank" if phishtank_key else ""), "detail":"No exact match found; this does not prove the URL is safe"}
