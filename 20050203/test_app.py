import unittest
from unittest.mock import patch
from detector import analyze_url
from app import app

class TestPhishingGuard(unittest.TestCase):
    @patch("detector.check_urlhaus", return_value=False)
    def test_unit_safe_url(self, _):
        res = analyze_url("https://www.university.edu")
        self.assertEqual(res["verdict"], "Low Risk")

    @patch("detector.check_urlhaus", return_value=False)
    def test_unit_phishing_url(self, _):
        res = analyze_url("http://192.168.1.1/login-verify-account.xyz")
        self.assertEqual(res["verdict"], "High Risk")

    @patch("detector.check_urlhaus", return_value=False)
    def test_integration_scan_endpoint(self, _):
        client = app.test_client()
        response = client.post("/api/scan", json={"url": "http://urgent-bank-login.tk"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("score", response.get_json())

if __name__ == "__main__":
    unittest.main()