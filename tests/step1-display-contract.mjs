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
  ['registry/state.js', [
    ["'use strict';\n\n", "'use strict';\n\nimport { studentClassLabel } from './student-display.js?v=20261212-step1-display';\n\n"],
    ["`Allocated class scope: ${e.classScopes.join(', ')}`", "`Allocated class scope: ${e.classScopes.map(key => studentClassLabel(key)).join(', ')}`"],
  ]],
  ['registry/pages.js', [
    ["./state.js?v=20261209b", "./state.js?v=20261212-scopefilter"],
    ['./student-display.js?v=20261211-batch2', `./student-display.js?v=${version}`],
    ["./format.js?v=20261209b", `./format.js?v=${version}`],
    ['new Option(item.display_name || labelClass(item.class_key), item.class_key)', 'new Option(labelClass(item.class_key, item.display_name), item.class_key)'],
    ["(catalog.classes || []).find((item) => item.class_key === classKey)?.display_name || labelClass(classKey)", "labelClass(classKey, (catalog.classes || []).find((item) => item.class_key === classKey)?.display_name)"],
  ]],
  ['registry/app.js', [
    ["./state.js?v=20261209b", "./state.js?v=20261212-scopefilter"],
    ['./student-display.js?v=20261211-batch2', `./student-display.js?v=${version}`],
    ['./format.js?v=20261209b', `./format.js?v=${version}`],
    ['./pages.js?v=20261211-batch2', './pages.js?v=20261212-scopefilter'],
    ['new Option(c.display_name || c.class_key, c.class_key)', 'new Option(studentClassLabel(c.class_key, c.display_name), c.class_key)'],
  ]],
  ['index.html', [['/registry/app.js?v=20261211-batch2', '/registry/app.js?v=20261212-scopefilter']]],
];
assert.match(read('registry/format.js'), /labelClass\(key, fallback = ''\)/);
for (const [path, replacements] of cases) {
  let expected = baseline(path);
  for (const [before, after] of replacements) {
    assert.ok(expected.includes(before), `${path}: baseline expression exists`);
    expected = expected.replaceAll(before, after);
  }
  let actual = read(path);
  if (path === 'registry/pages.js') {
    actual = actual.replace(/      const entitlements = state\.context\?\.entitlements \|\| \{\};[\s\S]*?      permittedClasses\.forEach\(item => \{/,
      '      const existing = new Set([...select.options].map(option => option.value));\n      catalog.classes.filter(item => item.is_active !== false).forEach(item => {');
  }
  assert.equal(actual, expected, `${path}: only display and asset versions allowed; original payloads/keys/auth preserved`);
}
assert.match(read('registry/pages.js'), /input\.value = item\.subject_index/);
assert.match(read('registry/pages.js'), /item\.class_key === classKey/);
const helper = read('registry/student-display.js');
const displayAliases = "  if (identity === 'ss1-general') return 'SS 1';\n  if (identity === 'ss1-commercial') return 'SS 1 Business';\n";
assert.ok(helper.includes(displayAliases), 'unified SS1 and historical commercial keys have presentation labels');
assert.equal(helper, baseline('registry/student-display.js').replace("  if (identity === 'creche')", displayAliases + "  if (identity === 'creche')"), 'only display aliases changed; stored identities and matching unchanged');
// Both DUTIES dropdowns format text only; their submitted values remain raw keys.
const app = read('registry/app.js');
for (const select of ['classSelect', 'subjectClass']) {
  assert.ok(app.includes(`${select}.add(new Option(studentClassLabel(c.class_key, c.display_name), c.class_key));`), `${select}: shared display formatter, unchanged option value`);
}
assert.ok(!app.includes('new Option(c.display_name || c.class_key, c.class_key)'));
// Source contracts for the formatter branches covering the reported legacy keys.
// These read implementation text only; they do not execute the formatter.
for (const [key, label, fragments] of [
  ['kg1', 'KG 1', ["kg: 'KG'", '${prefix} ${match[2]}${stream}']],
  ['primary2', 'Primary 2', ["primary: 'Primary'", '${prefix} ${match[2]}${stream}']],
  ['jss1', 'JSS 1', ["jss: 'JSS'", '${prefix} ${match[2]}${stream}']],
  ['ss2-arts', 'SS 2 Arts', ["ss: 'SS'", '(arts|science|business|general)', 'match[3][0].toUpperCase()']],
  ['ss1-general', 'SS 1', ["if (identity === 'ss1-general') return 'SS 1';"]],
]) {
  for (const fragment of fragments) assert.ok(helper.includes(fragment), `${key} → ${label}: existing display branch retained`);
}
console.log('STEP1 registry display source contracts passed (no runtime verification)');
