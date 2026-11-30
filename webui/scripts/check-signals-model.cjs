// Run with node scripts/check-signals-model.cjs; no browser or fixture server required.
// The browser summary for older JSON results must equal the server summary (cpag_core/signals.py).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');
const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, '../src/components/r20/analysis/signalsModel.ts'), 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } });
const model = new Module('signals-model'); model._compile(compiled.outputText, 'signals-model.cjs');
const { deriveLeads, validLeads } = model.exports;
const fixture = path.join(__dirname, '../../tests/fixtures/review-leads');
const analysis = JSON.parse(fs.readFileSync(path.join(fixture, 'analysis.json'), 'utf8'));
const expected = JSON.parse(fs.readFileSync(path.join(fixture, 'expected.json'), 'utf8'));
const derived = JSON.parse(JSON.stringify(deriveLeads(analysis)));
assert.deepEqual(derived, expected);
assert.ok(validLeads(derived));
assert.equal(validLeads({ ...derived, version: 'other' }), false);
assert.equal(validLeads({ ...derived, change_without_mapped_operation: { total: 0, items: [{}], by_tag: [] } }), false);
const bounded = deriveLeads({ operations: Array.from({ length: 5 }, (_, i) => ({ operation_id: `op-${i}`, assessment: 'no_expected_change_observed', time: { interval: [100 - i, 101 - i] }, mapping: { status: 'matched', asset_id: 'A', tag: 'T' } })), changes: [], orphan_change_ids: [] }, 2);
assert.deepEqual(bounded.expected_change_not_observed.items.map(item => item.operation_id), ['op-4', 'op-3']);
assert.equal(bounded.expected_change_not_observed.total, 5);
assert.equal(deriveLeads({}).operations.total, 0);
console.log('signals model ok');
