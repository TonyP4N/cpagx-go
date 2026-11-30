"""Analyst review leads: the same selection from JSON results and verified compact stores."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'services/analysis/src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cpag_core import shared_export as core  # noqa: E402
from cpag_core import shared_service as service  # noqa: E402
from cpag_core.dual_source import run_dual  # noqa: E402
from cpag_core.signals import DictSource, ReaderSource, summarize  # noqa: E402
import logix_fixtures as fx  # noqa: E402
from test_logix_protocol import BASE, profile  # noqa: E402

# The mapped Sim_PV=2.5 write lands at about BASE+2 s. FIT101 holds 0 through its
# 5 s window, then moves 0 -> 1 at 7-8 s with no mapped write to explain it.
FLAT_THEN_STEP = [(t, 0) for t in range(8)] + [(t, 1) for t in range(8, 11)]
EXPECTED = [(t, 0) for t in range(3)] + [(t, 2.5) for t in range(3, 11)]


def write_inputs(d, rows):
    (d / 'network.pcap').write_bytes(fx.pcap(fx.attack_like_capture()))
    (d / 'process.csv').write_text('time,FIT101_Pv\n' + ''.join(
        f'{datetime.fromtimestamp(BASE + t, timezone.utc).isoformat().replace("+00:00", "Z")},{v}\n' for t, v in rows))
    config = profile()
    config['storage_budget_version'] = service.BUDGET
    (d / 'profile.json').write_text(json.dumps(config))


class ReviewSignalTests(unittest.TestCase):
    def json_result(self, rows):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            write_inputs(d, rows)
            run_dual([str(d / 'network.pcap')], str(d / 'process.csv'), str(d / 'profile.json'), str(d / 'out'))
            return json.loads((d / 'out/analysis.json').read_text())

    def test_missing_expected_change_and_unlinked_change_are_both_selected(self):
        analysis = self.json_result(FLAT_THEN_STEP)
        result = summarize(DictSource(analysis), synthetic=True)
        missing, unlinked = result['expected_change_not_observed'], result['change_without_mapped_operation']
        self.assertEqual((missing['total'], unlinked['total']), (1, 1))
        [item] = missing['items']
        self.assertEqual((item['tag_path'], item['written_value'], item['expected_value'], item['tag']),
                         ('HMI_FIT101.Sim_PV', 2.5, 2.5, 'FIT101.Pv'))
        self.assertIn('no_expected_change_in_observed_window', item['counterevidence'])
        [change] = unlinked['items']
        self.assertEqual((change['tag'], change['before'], change['after']), ('FIT101.Pv', 0.0, 1.0))
        self.assertEqual(change['change_id'], analysis['orphan_change_ids'][0])
        self.assertEqual(unlinked['by_tag'], [{'asset_id': 'FIT101', 'tag': 'FIT101.Pv', 'count': 1}])
        self.assertEqual(result['operations']['mapped'], 1)
        self.assertEqual(sum(result['operations']['by_assessment'].values()), len(analysis['operations']))
        self.assertIn('no_observed_change_does_not_prove_no_effect', result['limitations'])

    def test_explained_change_yields_no_leads(self):
        result = summarize(DictSource(self.json_result(EXPECTED)))
        self.assertEqual(result['expected_change_not_observed']['total'], 0)
        self.assertEqual(result['change_without_mapped_operation']['total'], 0)
        self.assertEqual(result['operations']['by_assessment'].get('expected_change_observed'), 1)

    def test_items_are_bounded_but_totals_are_complete(self):
        analysis = {'operations': [{'operation_id': f'op-{i}', 'assessment': 'no_expected_change_observed',
                                    'time': {'interval': [100 - i, 101 - i]}, 'mapping': {'status': 'matched', 'asset_id': 'A', 'tag': 'T'}}
                                   for i in range(5)],
                    'changes': [{'event_id': f'c-{i}', 'result': {'asset_id': 'A', 'tag': 'T' if i % 2 else 'U', 'interval': [i, i + 1]}}
                                for i in range(4)],
                    'orphan_change_ids': ['c-0', 'c-1', 'c-3']}
        result = summarize(DictSource(analysis), limit=2)
        missing, unlinked = result['expected_change_not_observed'], result['change_without_mapped_operation']
        self.assertEqual((missing['total'], missing['returned']), (5, 2))
        self.assertEqual([item['operation_id'] for item in missing['items']], ['op-4', 'op-3'])
        self.assertEqual((unlinked['total'], unlinked['returned']), (3, 2))
        self.assertEqual([item['change_id'] for item in unlinked['items']], ['c-0', 'c-1'])
        self.assertEqual(unlinked['by_tag'], [{'asset_id': 'A', 'tag': 'T', 'count': 2}, {'asset_id': 'A', 'tag': 'U', 'count': 1}])
        with self.assertRaises(ValueError):
            summarize(DictSource(analysis), limit=201)

    def test_compact_store_and_service_action_match_json_result(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            write_inputs(d, FLAT_THEN_STEP)
            run_dual([str(d / 'network.pcap')], str(d / 'process.csv'), str(d / 'profile.json'), str(d / 'out'))
            expected = summarize(DictSource(json.loads((d / 'out/analysis.json').read_text())), synthetic=True)
            core.export_task([d / 'network.pcap'], d / 'process.csv', d / 'profile.json', d / 'compact', run_id='r', attempt_id=1)
            key = b'k' * 32
            approval = core.issue_approval(d / 'compact', key)
            with core.open_reader(d / 'compact', approval=approval, authority_key=key) as reader:
                read, original = [], reader.get

                def spy(name, *, path=(), **kwargs):
                    read.append(list(path))
                    return original(name, path=path, **kwargs)
                reader.get = spy
                self.assertEqual(summarize(ReaderSource(reader), synthetic=True), expected)
                # Only fields are read: no whole operation/change (with its covered-sample evidence) is materialized.
                self.assertTrue(read)
                self.assertFalse([path for path in read if len(path) <= 2 and path[:1] in (['operations'], ['changes'])])
                self.assertFalse([path for path in read if 'evidence_refs' in path or 'observation_evidence' in path])

            @contextmanager
            def verified(*args, **kwargs):
                with core.open_reader(d / 'compact', approval=approval, authority_key=key) as reader:
                    yield reader
            with patch.object(service, 'open_service_reader', verified):
                served = service.query(d / 'compact', {}, {}, key, {'action': 'signals'})
                self.assertEqual({k: v for k, v in served.items() if k not in ('storage_format', 'snapshot')}, expected)
                self.assertIsNone(served['snapshot'])
                with self.assertRaisesRegex(ValueError, 'snapshot_outside_history'):
                    service.query(d / 'compact', {}, {}, key, {'action': 'signals', 'snapshot': 0})

    def test_shared_fixture_matches_browser_model_expectation(self):
        # webui/scripts/check-signals-model.cjs asserts the browser model gives the same JSON.
        fixture = ROOT / 'tests/fixtures/review-leads'
        analysis = json.loads((fixture / 'analysis.json').read_text())
        self.assertEqual(summarize(DictSource(analysis), synthetic=analysis['synthetic']),
                         json.loads((fixture / 'expected.json').read_text()))


if __name__ == '__main__':
    unittest.main()
