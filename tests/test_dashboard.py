import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import audit
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
AI_RESULT = {
    'severity':'High', 'confidence':90, 'explanation':'Simulated test response.',
    'evidence':['Test evidence'], 'mitre_techniques':[], 'recommended_steps':['Review logs'],
}


def element(items, label):
    return next(item for item in items if item.label == label)


class DashboardFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.log = Path(self.temp.name) / 'audit.jsonl'
        self.patcher = patch.object(audit, 'LOG_FILE', self.log)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.ai = Mock(return_value=AI_RESULT)
        fake = types.ModuleType('analyzer')
        fake.analyze_with_ai = self.ai
        if 'analyzer' in sys.modules:
            self.addCleanup(sys.modules.__setitem__, 'analyzer', sys.modules['analyzer'])
        else:
            self.addCleanup(sys.modules.pop, 'analyzer', None)
        sys.modules['analyzer'] = fake

    def app(self):
        return AppTest.from_file(str(ROOT / 'dashboard.py')).run(timeout=20)


class DashboardTests(DashboardFixture):
    def test_analysis_notes_history_and_no_repeat_api_call(self):
        app = self.app()
        element(app.button, 'Analyze alert').click().run()
        self.assertFalse(app.exception)
        element(app.radio, 'Choose your decision').set_value('Escalate')
        element(app.text_area, 'Analyst notes').set_value('Investigate failed logins.')
        element(app.button, 'Save decision').click().run()
        self.assertFalse(app.exception)
        rows = [json.loads(x) for x in self.log.read_text().splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]['analyst_notes'], 'Investigate failed logins.')
        self.assertEqual(rows[0]['investigation_id'], rows[1]['investigation_id'])
        self.ai.assert_called_once()
        # A new session still sees saved history with no upload selected.
        app = self.app()
        element(app.radio, 'Alert source').set_value('Upload JSON').run()
        self.assertFalse(app.exception)
        self.assertTrue(any('Investigate failed logins.' in x.value for x in app.text))
        self.ai.assert_called_once()
        element(app.selectbox, 'Review status filter').select('Pending').run()
        self.assertTrue(any('No investigations match' in x.value for x in app.info))

    def test_invalid_alert_disables_analysis(self):
        app = self.app()
        sample = element(app.selectbox, 'Choose an alert')
        sample.select(ROOT / 'sample_alerts/invalid_alert.json').run()
        self.assertFalse(app.exception)
        self.assertTrue(element(app.button, 'Analyze alert').disabled)
        self.ai.assert_not_called()
        self.assertFalse(self.log.exists())

    def test_ai_failure_does_not_log_success(self):
        self.ai.side_effect = RuntimeError('Simulated service outage')
        app = self.app()
        element(app.button, 'Analyze alert').click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any('Could not complete' in x.value for x in app.error))
        self.assertFalse(self.log.exists())
