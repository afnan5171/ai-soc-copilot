import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit
from decision import compare_results, score_to_severity
from rules import analyze_alert
from validation import validate_alert

ROOT = Path(__file__).resolve().parents[1]


class CoreTests(unittest.TestCase):
    def test_rule_evaluation_cases(self):
        cases = json.loads((ROOT / 'evaluation/cases.json').read_text())
        for case in cases:
            with self.subTest(alert=case['alert_file']):
                alert = json.loads((ROOT / 'sample_alerts' / case['alert_file']).read_text())
                self.assertEqual(validate_alert(alert), [])
                self.assertEqual(score_to_severity(analyze_alert(alert)['score']),
                                 case['expected_rule_severity'])

    def test_score_boundaries(self):
        for score, expected in [(0,'Low'), (29,'Low'), (30,'Medium'),
                                (59,'Medium'), (60,'High'), (84,'High'),
                                (85,'Critical'), (100,'Critical')]:
            with self.subTest(score=score):
                self.assertEqual(score_to_severity(score), expected)

    def test_login_thresholds_and_case(self):
        for count, score in [(4,20), (5,50), (9,50), (10,70), (25,70)]:
            with self.subTest(count=count):
                alert = {'event_id':4625, 'username':'ADMIN', 'failed_login_count':count}
                self.assertEqual(analyze_alert(alert)['score'], score)

    def test_disagreement_requires_review(self):
        result = compare_results({'score':80}, {'severity':'Medium', 'confidence':99})
        self.assertTrue(result['review_required'])
        self.assertEqual(len(result['review_reasons']), 1)

    def test_confidence_boundary(self):
        for confidence, required in [(69,True), (70,False)]:
            result = compare_results({'score':80}, {'severity':'High','confidence':confidence})
            self.assertEqual(result['review_required'], required)

    def test_invalid_types_are_rejected(self):
        valid = {'alert_id':'TEST', 'event_id':4625}
        for field, value in [('event_id',True), ('event_id','4625'),
                             ('process',123), ('failed_login_count',-1),
                             ('failed_login_count',True), ('alert_id',' ')]:
            with self.subTest(field=field, value=value):
                self.assertTrue(validate_alert({**valid, field:value}))
        self.assertTrue(validate_alert([]))

    def test_notes_append_without_changing_investigation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'nested' / 'events.jsonl'
            with patch.object(audit, 'LOG_FILE', path):
                key = audit.log_investigation({'alert_id':'TEST'}, {'score':70}, {}, {})
                original = path.read_bytes()
                audit.log_analyst_decision(key, 'Escalate', '  Review café host  ')
                self.assertTrue(path.read_bytes().startswith(original))
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[1]['investigation_id'], key)
                self.assertEqual(rows[1]['analyst_notes'], 'Review café host')
                self.assertEqual(rows[0]['event_type'], 'investigation')

    def test_legacy_decision_call_still_works(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'events.jsonl'
            with patch.object(audit, 'LOG_FILE', path):
                audit.log_analyst_decision('old-id', 'Approve')
                self.assertEqual(json.loads(path.read_text())['analyst_notes'], '')

    def test_log_path_is_project_relative(self):
        self.assertEqual(audit.LOG_FILE, ROOT / 'logs/investigations.jsonl')
