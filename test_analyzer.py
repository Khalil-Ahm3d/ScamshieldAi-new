import unittest
from modules.message_analyzer import analyze_message
from modules.url_reputation import normalize_url

class AnalyzerTests(unittest.TestCase):
    def test_normalize(self): self.assertEqual(normalize_url('HTTPS://Example.com/a#x'),'https://example.com/a')
    def test_otp_high_risk(self):
        r=analyze_message('Please send your OTP now'); self.assertEqual(r['risk_level'],'High Risk')
    def test_plain_text_no_warning(self):
        r=analyze_message('Hello, meeting is at 4 pm'); self.assertEqual(r['risk_level'],'No clear warning signs')

if __name__ == '__main__': unittest.main()
