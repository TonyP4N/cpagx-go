"""Analyst review leads: a read-only projection over an already verified analysis.

Two published facts are the most useful starting points for an analyst, and
both are easy to lose among thousands of routine records:

* ``expected_change_not_observed``: a mapped write whose expected process
  transition was not seen in fully covered samples of its window
  (operation ``assessment == 'no_expected_change_observed'``).
* ``change_without_mapped_operation``: an observed process transition that no
  candidate links to any mapped operation (``orphan_change_ids``).

This module only selects and counts existing records. It adds no new facts:
an unseen change does not prove the write had no effect, an unlinked change
does not prove an unseen operation, and neither is an attack verdict.
"""
from collections import Counter

VERSION = 'analyst-review-leads-1'
ITEM_LIMIT = 200
NO_EFFECT = 'no_expected_change_observed'
LIMITATIONS = ['selection_of_published_records_only', 'no_observed_change_does_not_prove_no_effect',
               'unlinked_change_does_not_prove_unseen_operation', 'no_causality_or_attack_asserted']


class DictSource:
    """Signals over an in-memory analysis document (legacy JSON results, tests)."""

    def __init__(self, analysis):
        self.analysis = analysis

    def count(self, kind):
        return len(self.analysis.get(kind) or [])

    def field(self, kind, index, path):
        value = self.analysis[kind][index]
        for part in path:
            value = value.get(part) if isinstance(value, dict) else None
        return value

    def row(self, kind, index):
        return self.analysis[kind][index]

    def orphans(self):
        return list(self.analysis.get('orphan_change_ids') or [])


class ReaderSource:
    """Signals over a verified shared-observation reader, reading only needed fields."""

    def __init__(self, reader, root='analysis.json', base=()):
        self.reader, self.root, self.base = reader, root, list(base)

    def _get(self, path):
        return self.reader.get(self.root, path=self.base + list(path))

    def _optional(self, path):
        try:
            return self._get(path)
        except ValueError as error:
            if str(error) == 'shared_selection_missing':
                return None
            raise

    def count(self, kind):
        page = self.reader.page(self.root, path=self.base + [kind], offset=0, limit=1)
        return page['total']

    def field(self, kind, index, path):
        return self._optional([kind, index] + list(path))

    def row(self, kind, index):
        return self._get([kind, index])

    def orphans(self):
        return list(self._optional(['orphan_change_ids']) or [])


def _first(interval):
    return interval[0] if isinstance(interval, list) and interval and isinstance(interval[0], (int, float)) else None


def _order_key(entry):
    start, identity = entry[1], entry[2]
    return (start if start is not None else float('inf'), str(identity))


def _operation_item(op):
    mapping = op.get('mapping') or {}
    return {'operation_id': op.get('operation_id'), 'interval': (op.get('time') or {}).get('interval'),
            'operation': op.get('operation'), 'tag_path': op.get('tag_path'), 'written_value': op.get('written_value'),
            'source_endpoint': op.get('source_endpoint'), 'destination_endpoint': op.get('destination_endpoint'),
            'asset_id': mapping.get('asset_id'), 'tag': mapping.get('tag'), 'expected_value': mapping.get('expected_value'),
            'rule_ids': mapping.get('rule_ids') or [], 'response_state': (op.get('response') or {}).get('state'),
            'window': op.get('window'), 'counterevidence': sorted({c.get('reason') for c in op.get('counterevidence') or [] if c.get('reason')}),
            'unknown_reasons': op.get('unknown_reasons') or []}


def _change_item(change):
    result = change.get('result') or {}
    return {'change_id': change.get('event_id'), 'interval': result.get('interval'), 'time_range': change.get('time_range'),
            'asset_id': result.get('asset_id'), 'tag': result.get('tag'), 'before': result.get('before'), 'after': result.get('after')}


def summarize(source, *, limit=ITEM_LIMIT, synthetic=None):
    if type(limit) is not int or not 1 <= limit <= ITEM_LIMIT:
        raise ValueError('signals_limit_invalid')
    assessments, mapped, flagged = Counter(), 0, []
    for index in range(source.count('operations')):
        assessment = source.field('operations', index, ['assessment']) or 'unknown'
        assessments[assessment] += 1
        if source.field('operations', index, ['mapping', 'status']) == 'matched':
            mapped += 1
        if assessment == NO_EFFECT:
            flagged.append((index, _first(source.field('operations', index, ['time', 'interval'])),
                            source.field('operations', index, ['operation_id']),
                            (source.field('operations', index, ['mapping', 'asset_id']), source.field('operations', index, ['mapping', 'tag']))))
    orphan_ids, unlinked = set(source.orphans()), []
    if orphan_ids:
        for index in range(source.count('changes')):
            identity = source.field('changes', index, ['event_id'])
            if identity in orphan_ids:
                unlinked.append((index, _first(source.field('changes', index, ['result', 'interval'])), identity,
                                 (source.field('changes', index, ['result', 'asset_id']), source.field('changes', index, ['result', 'tag']))))
    # Totals and groups cover every record; full rows are read only for the bounded, time-ordered item list.
    flagged.sort(key=_order_key);unlinked.sort(key=_order_key)
    no_effect = [_operation_item(source.row('operations', entry[0])) for entry in flagged[:limit]]
    orphans = [_change_item(source.row('changes', entry[0])) for entry in unlinked[:limit]]
    by_target, by_tag = Counter(entry[3] for entry in flagged), Counter(entry[3] for entry in unlinked)

    def groups(counter):
        return [{'asset_id': a, 'tag': t, 'count': n} for (a, t), n in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0][0] or '', kv[0][1] or ''))]

    return {'version': VERSION, 'synthetic': synthetic, 'limitations': LIMITATIONS,
            'operations': {'total': sum(assessments.values()), 'mapped': mapped, 'by_assessment': dict(sorted(assessments.items()))},
            'changes': {'total': source.count('changes')},
            'expected_change_not_observed': {'total': len(flagged), 'returned': len(no_effect),
                                             'by_target': groups(by_target), 'items': no_effect},
            'change_without_mapped_operation': {'total': len(unlinked), 'returned': len(orphans),
                                                'by_tag': groups(by_tag), 'items': orphans}}
