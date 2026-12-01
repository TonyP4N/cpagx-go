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
            if isinstance(value, dict):
                value = value.get(part)
            elif isinstance(value, list) and type(part) is int and 0 <= part < len(value):
                value = value[part]
            else:
                return None
        return value

    def length(self, kind, index, path):
        value = self.field(kind, index, path)
        return len(value) if isinstance(value, list) else 0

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

    def length(self, kind, index, path):
        try:
            return self.reader.page(self.root, path=self.base + [kind, index] + list(path), offset=0, limit=1)['total']
        except ValueError as error:
            if str(error) in ('shared_selection_missing', 'shared_page_requires_array'):
                return 0
            raise

    def orphans(self):
        return list(self._optional(['orphan_change_ids']) or [])


def _first(interval):
    return interval[0] if isinstance(interval, list) and interval and isinstance(interval[0], (int, float)) else None


def _order_key(entry):
    start, identity = entry[1], entry[2]
    return (start if start is not None else float('inf'), str(identity))


def _operation_item(source, index):
    # Field-by-field projection: covered-sample evidence arrays inside a record are never materialized.
    def get(*path):
        return source.field('operations', index, list(path))
    reasons = {get('counterevidence', number, 'reason') for number in range(source.length('operations', index, ['counterevidence']))}
    return {'operation_id': get('operation_id'), 'interval': get('time', 'interval'),
            'operation': get('operation'), 'tag_path': get('tag_path'), 'written_value': get('written_value'),
            'source_endpoint': get('source_endpoint'), 'destination_endpoint': get('destination_endpoint'),
            'asset_id': get('mapping', 'asset_id'), 'tag': get('mapping', 'tag'), 'expected_value': get('mapping', 'expected_value'),
            'rule_ids': get('mapping', 'rule_ids') or [], 'response_state': get('response', 'state'),
            'window': get('window'), 'counterevidence': sorted(reason for reason in reasons if reason),
            'unknown_reasons': get('unknown_reasons') or []}


def _change_item(source, index):
    def get(*path):
        return source.field('changes', index, list(path))
    return {'change_id': get('event_id'), 'interval': get('result', 'interval'), 'time_range': get('time_range'),
            'asset_id': get('result', 'asset_id'), 'tag': get('result', 'tag'), 'before': get('result', 'before'), 'after': get('result', 'after')}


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
    no_effect = [_operation_item(source, entry[0]) for entry in flagged[:limit]]
    orphans = [_change_item(source, entry[0]) for entry in unlinked[:limit]]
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
