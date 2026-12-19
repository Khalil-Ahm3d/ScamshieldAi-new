"""Offline message heuristics plus external URL reputation checks."""
import re
from .url_reputation import check_url

URL_RE = re.compile(r"https?://[^\s<>]+|(?:www\.)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s<>]*)?")
SECRET_RE = re.compile(r"\b(otp|one[- ]time password|pin|password|passcode|cnic)\b", re.I)
PAY_RE = re.compile(r"(pay|send|transfer|deposit).{0,35}(fee|money|payment|rupee|rs\.?|advance)|(?:fee|payment).{0,35}(job|prize|reward)", re.I)
URGENCY_RE = re.compile(r"urgent|immediately|hurry|today|blocked|suspend|last chance| فوراً|جلدی|بلاک", re.I)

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
    if language=="Urdu":
        # Keep the UI language consistent; Urdu explanation is provided for standard findings.
        translated=[]
        for r in reasons:
            if "sensitive OTP" in r: translated.append("پیغام حساس او ٹی پی، پن، پاس ورڈ یا شناختی کارڈ کی معلومات مانگ رہا ہے۔")
            elif "advance payment" in r: translated.append("پیغام پیشگی رقم یا ادائیگی مانگتا معلوم ہوتا ہے۔")
            elif "Urgent language" in r: translated.append("پیغام میں جلدی یا دھمکی کے ذریعے دباؤ ڈالا جا رہا ہے۔")
            elif "listed as malicious" in r: translated.append("ایک لنک کو نقصان دہ روابط کی فہرست میں پایا گیا ہے۔")
            elif "not verified" in r: translated.append("ایک لنک فشنگ ڈیٹابیس میں موجود ہے، مگر اس کی تصدیق نہیں ہوئی۔")
            elif "could not be reached" in r: translated.append("لنک کی جانچ کرنے والی سروس دستیاب نہیں تھی۔")
            else: translated.append("موجودہ جانچ میں دھوکہ دہی کی واضح علامت نہیں ملی۔")
        reasons=translated; safe="اپنا او ٹی پی، پن یا پاس ورڈ کسی کو نہ دیں۔ متعلقہ ادارے کی سرکاری ایپ یا رابطہ نمبر سے تصدیق کریں۔"
    return {"risk_level":risk,"reasons":reasons[:3],"safe_next_step":safe,"missing_information":"None","links":links}
