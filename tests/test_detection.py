
import unittest
import pandas as pd

from src.detection import analyze_logs


class TestSentinelAIDetection(unittest.TestCase):

    def setUp(self):
        self.logs = pd.DataFrame([
            {
                "event_id": f"EVT{i}",
                "timestamp": "2026-12-23 10:00:00",
                "username": f"user{i}",
                "src_ip": f"192.168.1.{i}",
                "country": "IN",
                "hour": 12,
                "failed_attempts": 0,
                "login_success": 1,
                "new_device": 0,
                "bytes_sent": 1000
            }
            for i in range(1, 9)
        ])

    def test_output_contains_detection_columns(self):
        result = analyze_logs(self.logs)

        expected_columns = [
            "ml_anomaly",
            "anomaly_score",
            "rule_score",
            "risk_score",
            "severity",
            "needs_review",
            "detection_reasons"
        ]

        for column in expected_columns:
            self.assertIn(column, result.columns)

    def test_multiple_failed_logins_are_detected(self):
        logs = self.logs.copy()

        logs.loc[0, "failed_attempts"] = 6
        logs.loc[0, "login_success"] = 1

        result = analyze_logs(logs)
        event = result[result["event_id"] == "EVT1"].iloc[0]

        self.assertGreaterEqual(event["rule_score"], 50)
        self.assertIn(
            "Multiple failed login attempts",
            event["detection_reasons"]
        )

    def test_country_baseline_is_configurable(self):
        logs = self.logs.copy()
        logs.loc[0, "country"] = "US"

        result = analyze_logs(
            logs,
            expected_countries={"IN", "US"}
        )

        event = result[result["event_id"] == "EVT1"].iloc[0]

        self.assertNotIn(
            "Login from outside configured country baseline",
            event["detection_reasons"]
        )

    def test_missing_columns_raise_error(self):
        logs = pd.DataFrame({"username": ["test"]})

        with self.assertRaises(ValueError):
            analyze_logs(logs)

    def test_empty_dataset_raises_error(self):
        logs = pd.DataFrame(columns=[
            "event_id", "timestamp", "username", "src_ip",
            "country", "hour", "failed_attempts",
            "login_success", "new_device", "bytes_sent"
        ])

        with self.assertRaises(ValueError):
            analyze_logs(logs)


if __name__ == "__main__":
    unittest.main()
