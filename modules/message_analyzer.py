"""Offline message heuristics plus external URL reputation checks."""
import re
from .url_reputation import check_url

URL_RE = re.compile(r"https?://[^\s<>]+|(?:www\.)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s<>]*)?")
SECRET_RE = re.compile(r"\b(otp|one[- ]time password|pin|password|passcode|cnic)\b", re.I)
PAY_RE = re.compile(r"(pay|send|transfer|deposit).{0,35}(fee|money|payment|rupee|rs\.?|advance)|(?:fee|payment).{0,35}(job|prize|reward)", re.I)
URGENCY_RE = re.compile(r"urgent|immediately|hurry|today|blocked|suspend|last chance| فوراً|جلدی|بلاک", re.I)

def _urdu_reason(r):
    if "sensitive OTP" in r: return "پیغام حساس او ٹی پی، پن، پاس ورڈ یا شناختی کارڈ کی معلومات مانگ رہا ہے۔"
    if "advance payment" in r: return "پیغام پیشگی رقم یا ادائیگی مانگتا معلوم ہوتا ہے۔"
    if "Urgent language" in r: return "پیغام میں جلدی یا دھمکی کے ذریعے دباؤ ڈالا جا رہا ہے۔"
    if "listed as malicious" in r: return "ایک لنک کو نقصان دہ روابط کی فہرست میں پایا گیا ہے۔"
    if "not verified" in r: return "ایک لنک فشنگ ڈیٹابیس میں موجود ہے، مگر اس کی تصدیق نہیں ہوئی۔"
    if "could not be reached" in r: return "لنک کی جانچ کرنے والی سروس دستیاب نہیں تھی۔"
    if "A clean result" in r: return "صاف نتیجے کا مطلب یہ نہیں کہ بھیجنے والا یا لنک اصلی ہے۔"
    return "موجودہ جانچ میں دھوکہ دہی کی واضح علامت نہیں ملی۔"

def analyze_message(message, language="English", phishtank_key=""):
    text = message or ""
    reasons=[]; links=[]
    urls=URL_RE.findall(text)
    for raw in urls:
        result=check_url(raw, phishtank_key)
        links.append({"url":raw, **result})
    if SECRET_RE.search(text): reasons.append("The message asks for sensitive OTP, PIN, password or CNIC information.")
    if PAY_RE.search(text): reasons.append("It appears to request an advance payment or money transfer.")
    if URGENCY_RE.search(text): reasons.append("Urgent language or threats may be pressuring the recipient.")
    for item in links:
        if item['status']=="known_malicious": reasons.append(f"A link is listed as malicious by {item['source']}.")
        elif item['status']=="listed_unverified": reasons.append("A link appears in a phishing database but is not verified.")
        elif item['status']=="unavailable": reasons.append("The URL reputation service could not be reached.")
    if any(x['status']=="known_malicious" for x in links) or SECRET_RE.search(text): risk="High Risk"
    elif reasons or links and any(x['status'] in ("listed_unverified","unavailable") for x in links): risk="Suspicious"
    else: risk="No clear warning signs"
    if not reasons: reasons=["No obvious scam indicators were detected by the current checks.", "A clean result does not guarantee that the sender or link is genuine."]
    safe="Do not share OTPs, PINs or passwords. Verify requests using the organisation's official app or contact details."
    reasons_en = reasons[:3]
    safe_en = safe
    reasons_ur = [_urdu_reason(r) for r in reasons_en]
    safe_ur = "اپنا او ٹی پی، پن یا پاس ورڈ کسی کو نہ دیں۔ متعلقہ ادارے کی سرکاری ایپ یا رابطہ نمبر سے تصدیق کریں۔"
    urdu = language == "Urdu"
    return {
        "risk_level": risk,
        "reasons": reasons_ur if urdu else reasons_en,
        "safe_next_step": safe_ur if urdu else safe_en,
        # Both languages are always returned so the app can build an English
        # and an Urdu PDF report from a single scan (no second URL lookup).
        "reasons_en": reasons_en, "reasons_ur": reasons_ur,
        "safe_next_step_en": safe_en, "safe_next_step_ur": safe_ur,
        "missing_information": "None",
        "links": links,
    }
