import unittest
from log_sentinel import analyze
class TestAnalyze(unittest.TestCase):
    def test_brute_force(self):
        lines = ["Failed password for root from 203.0.113.7 port 22"] * 6
        r = analyze(lines, threshold=5)
        self.assertEqual(r["suspects"][0]["ip"], "203.0.113.7")
    def test_quiet_log(self):
        self.assertEqual(analyze(["Accepted password from 192.0.2.1"])["suspects"], [])
if __name__ == "__main__":
    unittest.main()
