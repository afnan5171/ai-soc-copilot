import unittest
from pathlib import Path
from unittest.mock import patch

from rules import analyze_alert
from splunk_import import read_detections
from validation import validate_alert
from test_dashboard import DashboardFixture, element

DEMO = (Path(__file__).resolve().parents[1] / "lab/demo.csv").read_bytes()


class ImportTests(unittest.TestCase):
    def test_normalization(self):
        alerts = read_detections(DEMO)
        self.assertEqual(len(alerts), 2)
        self.assertEqual([validate_alert(a) for a in alerts], [[], []])
        self.assertEqual([analyze_alert(a)["score"] for a in alerts], [70, 30])
        self.assertEqual(alerts[0]["timestamp"], "2026-01-01T00:00:00+00:00")

    def test_duplicates(self):
        duplicate = DEMO.splitlines(True)[1]
        self.assertEqual(read_detections(DEMO + duplicate), read_detections(DEMO))
        with self.assertRaises(ValueError):
            read_detections(DEMO + duplicate.replace(b",25", b",26"))

    def test_rejects_bad_exports(self):
        for data in (b"", b"raw\nsecret", DEMO.replace(b",25", b",4"),
                     DEMO.replace(b"192.0.2.21", b"bad"), DEMO + b"\xff"):
            with self.subTest(data=data[:10]), self.assertRaises(ValueError):
                read_detections(data)


class ImportFlow(DashboardFixture):

    def test_selected_summary_only(self):
        with patch("streamlit.file_uploader") as upload:
            upload.return_value.getvalue.return_value = DEMO
            app = self.app()
            element(app.radio, "Alert source").set_value("Splunk CSV").run()
            self.assertFalse(app.exception)
            self.ai.assert_not_called()
            element(app.selectbox, "Choose a failed-login detection").select(1).run()
            element(app.button, "Analyze alert").click().run()
            self.assertFalse(app.exception)
            self.ai.assert_called_once_with(read_detections(DEMO)[1])
            app.run()
            self.assertTrue(any("already appears" in i.value for i in app.info))
            self.ai.assert_called_once()
