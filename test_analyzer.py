import json
import unittest
from unittest.mock import MagicMock, patch

from modules import message_analyzer as ma
from modules.message_analyzer import analyze_message
from modules.url_reputation import normalize_url

NO_MATCH = {"status": "no_match", "source": "OpenPhish", "detail": "No exact match found"}
MALICIOUS = {"status": "known_malicious", "source": "OpenPhish", "detail": "Exact URL found in phishing feed"}


def groq_reply(risk="High Risk", reasons_en=None, reasons_ur=None, step_en="Do not share it.",
               step_ur="کسی کو نہ بتائیں۔"):
    """A fake Groq HTTP response."""
    content = json.dumps({
        "risk_level": risk,
        "reasons_en": reasons_en or ["Reason one.", "Reason two."],
        "reasons_ur": reasons_ur or ["پہلی وجہ۔", "دوسری وجہ۔"],
        "safe_next_step_en": step_en,
        "safe_next_step_ur": step_ur,
        "missing_information_en": "None",
        "missing_information_ur": "None",
    }, ensure_ascii=False)
    resp = MagicMock()
    resp.status_code = 200
    resp.text = content
    resp.json.return_value = {"choices": [{"message": {"content": content}}]}
    return resp


def http_error(code, body="error"):
    resp = MagicMock()
    resp.status_code = code
    resp.text = body
    return resp


def with_key(key):
    """Pretend the Streamlit secret GROQ_API_KEY has this value ('' = not set)."""
    return patch.object(ma, "_secret", side_effect=lambda name: key if name == "GROQ_API_KEY" else "")


class AnalyzerTests(unittest.TestCase):
    # ---- original tests (no Groq key: rule-based checks) ----
    def test_normalize(self): self.assertEqual(normalize_url('HTTPS://Example.com/a#x'), 'https://example.com/a')

    def test_otp_high_risk(self):
        with with_key(""):
            r = analyze_message('Please send your OTP now'); self.assertEqual(r['risk_level'], 'High Risk')
            self.assertEqual(r['engine'], 'rules')

    def test_plain_text_no_warning(self):
        with with_key(""):
            r = analyze_message('Hello, meeting is at 4 pm'); self.assertEqual(r['risk_level'], 'No clear warning signs')

    # ---- Groq tests (fake replies, no internet needed) ----
    def test_groq_success_returns_both_languages(self):
        with with_key("gsk_test"), patch.object(ma, "_post", return_value=groq_reply()):
            r = analyze_message("Pay Rs 3000 fee to get your job", "Urdu")
        self.assertEqual(r["engine"], "groq")
        self.assertEqual(r["risk_level"], "High Risk")
        self.assertEqual(r["reasons"], r["reasons_ur"])
        self.assertTrue(r["reasons_en"] and r["safe_next_step_en"] and r["safe_next_step_ur"])

    def test_groq_otp_only_message_is_safe(self):
        reply = groq_reply("No clear warning signs")
        with with_key("gsk_test"), patch.object(ma, "_post", return_value=reply):
            r = analyze_message("Your OTP is 482913. Do not share it with anyone.")
        self.assertEqual(r["risk_level"], "No clear warning signs")  # the old rules would say High Risk

    def test_floor_ai_cannot_lower_secret_request(self):
        reply = groq_reply("No clear warning signs")
        with with_key("gsk_test"), patch.object(ma, "_post", return_value=reply):
            r = analyze_message("Please share your OTP to claim your reward")
        self.assertEqual(r["risk_level"], "High Risk")

    def test_floor_malicious_link_is_high_risk(self):
        reply = groq_reply("No clear warning signs")
        with with_key("gsk_test"), patch.object(ma, "_post", return_value=reply), \
                patch.object(ma, "check_url", return_value=MALICIOUS):
            r = analyze_message("Look at http://bad.example.com/login")
        self.assertEqual(r["risk_level"], "High Risk")
        self.assertIn("malicious", r["reasons_en"][0])

    def test_groq_bad_key_falls_back_to_rules(self):
        with with_key("gsk_test"), patch.object(ma, "_post", return_value=http_error(401, "Invalid API Key")):
            r = analyze_message("Please send your OTP now")
        self.assertEqual(r["engine"], "rules")
        self.assertIn("refused the key", r["engine_note"])
        self.assertEqual(r["risk_level"], "High Risk")

    def test_groq_network_error_falls_back_to_rules(self):
        with with_key("gsk_test"), patch.object(ma, "_post", side_effect=ma.requests.ConnectionError("down")):
            r = analyze_message("Hello, meeting is at 4 pm")
        self.assertEqual(r["engine"], "rules")
        self.assertEqual(r["risk_level"], "No clear warning signs")

    def test_urdu_with_english_letters_falls_back(self):
        bad = groq_reply(reasons_ur=["It asks for OTP.", "Threat."], step_ur="Do not share.")
        with with_key("gsk_test"), patch.object(ma, "_post", return_value=bad):
            r = analyze_message("Aap ka account band ho jaye ga", "Urdu")
        self.assertEqual(r["engine"], "rules")
        self.assertIn("English letters", r["engine_note"])

    def test_missing_model_tries_next_model(self):
        calls = []

        def fake_post(key, payload):
            calls.append(payload["model"])
            return http_error(404, "model not found") if len(calls) == 1 else groq_reply("Suspicious")

        with with_key("gsk_test"), patch.object(ma, "_post", side_effect=fake_post):
            r = analyze_message("Check this offer")
        self.assertEqual(r["engine"], "groq")
        self.assertEqual(len(set(calls)), 2)


if __name__ == '__main__': unittest.main()
