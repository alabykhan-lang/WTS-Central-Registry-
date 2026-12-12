// Source-only contract: no application imports, execution, DOM, APIs or DB.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const root = new URL('../', import.meta.url);
const state = readFileSync(new URL('registry/state.js', root), 'utf8');
const pages = readFileSync(new URL('registry/pages.js', root), 'utf8');
assert.match(state, /Allocated class scope: \$\{[^}]*studentClassLabel\([^}]*\)\}/);
assert.match(pages, /const entitlements = state\.context\?\.entitlements \|\| \{\}/);
assert.match(pages, /const canReadClass = \(item\) => hasCapability\('students\.school\.read'\)[\s\S]*students\.stage\.read[\s\S]*students\.class\.read/);
assert.match(pages, /catalog\.classes\.filter\(item => item\.is_active !== false && canReadClass\(item\)\)/);
assert.match(pages, /entitlements\.stageScopes\?\.includes\(item\.stage_code\)/);
assert.match(pages, /entitlements\.classScopes\?\.includes\(item\.class_key\)/);
assert.match(pages, /new Option\(studentClassLabel\(item\.class_key, item\.display_name\), item\.class_key\)/);
console.log('Registry scope display/filter source contracts passed (no runtime verification)');
