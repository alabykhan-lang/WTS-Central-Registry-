// Source-only: no application imports, execution, DOM, APIs or DB.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');
const baseline = path => execFileSync('git', ['show', `d52d5a2:${path}`], { cwd: root, encoding: 'utf8' });
const version = '20261212-step1-display';
const cases = [
  ['registry/format.js', [
    ["'use strict';", "'use strict';\nimport { studentClassLabel } from './student-display.js?v=20261212-step1-display';"],
    ["export function labelClass(key) { return String(key || '').replace(/-/g,' ').replace(/\\b\\w/g, (c) => c.toUpperCase()); }", "export function labelClass(key, fallback = '') { return studentClassLabel(key, fallback); }"],
  ]],
  ['registry/pages.js', [
    ['./student-display.js?v=20261211-batch2', `./student-display.js?v=${version}`],
    ["./format.js?v=20261209b", `./format.js?v=${version}`],
    ['new Option(item.display_name || labelClass(item.class_key), item.class_key)', 'new Option(labelClass(item.class_key, item.display_name), item.class_key)'],
    ["(catalog.classes || []).find((item) => item.class_key === classKey)?.display_name || labelClass(classKey)", "labelClass(classKey, (catalog.classes || []).find((item) => item.class_key === classKey)?.display_name)"],
  ]],
  ['registry/app.js', [
    ['./student-display.js?v=20261211-batch2', `./student-display.js?v=${version}`],
    ['./format.js?v=20261209b', `./format.js?v=${version}`],
    ['./pages.js?v=20261211-batch2', `./pages.js?v=${version}`],
  ]],
  ['index.html', [['/registry/app.js?v=20261211-batch2', `/registry/app.js?v=${version}`]]],
];
assert.match(read('registry/format.js'), /labelClass\(key, fallback = ''\)/);
for (const [path, replacements] of cases) {
  let expected = baseline(path);
  for (const [before, after] of replacements) {
    assert.ok(expected.includes(before), `${path}: baseline expression exists`);
    expected = expected.replaceAll(before, after);
  }
  assert.equal(read(path), expected, `${path}: only display and asset versions allowed; original payloads/keys/auth preserved`);
}
assert.match(read('registry/pages.js'), /input\.value = item\.subject_index/);
assert.match(read('registry/pages.js'), /item\.class_key === classKey/);
const helper = read('registry/student-display.js');
const displayAliases = "  if (identity === 'ss1-general') return 'SS 1';\n  if (identity === 'ss1-commercial') return 'SS 1 Business';\n";
assert.ok(helper.includes(displayAliases), 'unified SS1 and historical commercial keys have presentation labels');
assert.equal(helper, baseline('registry/student-display.js').replace("  if (identity === 'creche')", displayAliases + "  if (identity === 'creche')"), 'only display aliases changed; stored identities and matching unchanged');
console.log('STEP1 registry display source contracts passed (no runtime verification)');
