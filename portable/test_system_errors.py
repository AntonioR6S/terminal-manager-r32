import json,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).with_name('providers')))
import system_errors as s

class JournalSummary(unittest.TestCase):
    def test_only_aggregate(self):
        raw=b'\n'.join(json.dumps({'PRIORITY':p,'MESSAGE':'private fixture'}).encode() for p in ['3','3','4'])
        r=s.summarize(raw)
        self.assertEqual(r['state'],'sample_observed')
        self.assertEqual(r['priority_counts'],{'0':0,'1':0,'2':0,'3':2,'4':1})
        self.assertNotIn('private',json.dumps(r));self.assertFalse(r['complete_coverage'])
    def test_empty_inaccessible_or_invalid_unknown(self):
        for raw in (None,b'',b'garbage',b'{"PRIORITY":5}',b'{"PRIORITY":"5"}',b'[]',b'x'*(s.LIMIT+1)):
            with self.subTest(raw_type=type(raw)):
                r=s.summarize(raw);self.assertEqual(r['state'],'not_observable');self.assertIsNone(r['events_sampled'])
    def test_sample_limit(self):
        raw=b'{"PRIORITY":"3"}\n'*s.MAX_ROWS
        self.assertTrue(s.summarize(raw)['sample_limit_reached'])
        self.assertEqual(s.summarize(raw+b'{"PRIORITY":"3"}\n')['state'],'not_observable')
    def test_collect_unavailable(self):
        with patch.object(s,'_read',return_value=None):self.assertEqual(s.collect()['state'],'not_observable')
