// Source contracts only: never import/execute the app or contact a service.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
const root = new URL('../', import.meta.url);
const read = path => readFile(new URL(path, root), 'utf8');
const [app, profileSql, readSql, endpoint] = await Promise.all([
  read('registry/app.js'),
  read('supabase/migrations/20260910085719_registry_profile_tools.sql'),
  read('supabase/migrations/20261209180000_registry_student_read_scope.sql'),
  read('api/registry-profile.js'),
]);
const studentProjection = profileSql.slice(profileSql.indexOf("'targetType', 'student'"), profileSql.indexOf("'portfolios'"));
assert.match(studentProjection, /'gender', v_student\.gender/);
assert.doesNotMatch(studentProjection, /date_of_birth|birth_date|\bdob\b/);
assert.match(endpoint, /school_registry_profile_session_api/);
for (const field of ['fullName', 'primaryPhone', 'whatsappPhone', 'email', 'relationship', 'status']) {
  assert.ok(readSql.includes(`'${field}'`), `guardian contract exposes ${field}`);
}
assert.match(app, /function profileRecordedValue\(record,key\)/, 'profile must distinguish unavailable fields from empty recorded fields');
assert.match(app, /Object\.prototype\.hasOwnProperty\.call\(record,key\)/);
assert.match(app, /return 'Unavailable'/);
assert.match(app, /return 'Not recorded'/);
assert.match(app, /<span>Date of birth<\/span>/);
assert.match(app, /profileRecordedValue\(profile,'date_of_birth'\)/);
assert.match(app, /<span>Gender<\/span>/);
assert.match(app, /profileRecordedValue\(profile,'gender'\)/);
assert.match(app, /studentClassLabel\(profile\.class_key,profile\.class_label/);
const guardians = app.slice(app.indexOf('async function loadProfileGuardians('), app.indexOf('async function openProfileDialog('));
assert.match(guardians, /Array\.isArray\(data\.guardians\)/, 'malformed guardian response is unavailable, not missing');
assert.match(guardians, /activeProfile!==owner/);
assert.match(guardians, /requestVersion!==profileRequestVersion/);
assert.match(guardians, /\$\('#profileGuardianList'\)!==box/);
assert.match(guardians, /Guardian details unavailable/);
assert.match(guardians, /No parent or guardian record/);
assert.match(guardians, /Email/);
assert.match(guardians, /WhatsApp/);
assert.doesNotMatch(guardians, /wa!==phone/);
assert.match(guardians, /profileRecordedValue\(g,'email'\)/);
const open = app.slice(app.indexOf('async function openProfileDialog('), app.indexOf('async function handleSignature('));
assert.match(open, /\+\+profileRequestVersion/);
assert.match(open, /if\(requestVersion!==profileRequestVersion\)return/);
assert.ok(open.indexOf('if(requestVersion!==profileRequestVersion)return') < open.indexOf('activeProfile={'));
assert.match(app, /function closeProfileDialog\(\)\{profileRequestVersion\+\+;activeProfile=null;/);
assert.match(app, /addEventListener\('cancel',closeProfileDialog\)/);
const handler = app.slice(app.indexOf('async function handleStudentAction('), app.indexOf('async function handleStaffAction('));
assert.ok(handler.indexOf("button.dataset.studentAction==='profile'") < handler.indexOf("registryRequest('read','student'"), 'profile intent must be captured before an unrelated async student read');
const failure = open.slice(open.indexOf('catch(error)'), open.indexOf('activeProfile={'));
assert.match(failure, /if\(requestVersion!==profileRequestVersion\)return;[\s\S]*Profile could not be loaded/);
assert.match(failure, /setAttribute\('aria-busy','false'\)/);
assert.match(failure, /retry\.textContent='Retry'/);
assert.match(failure, /if\(requestVersion!==profileRequestVersion\)return;[\s\S]*openProfileDialog\(targetType,targetId\)\.catch\(showError\)/);
assert.doesNotMatch(failure, /throw error/);
assert.match(open, /setAttribute\('aria-busy','true'\)[\s\S]*dialog\.showModal\(\)[\s\S]*await profileRequest/);
assert.match(open, /if\(requestVersion!==profileRequestVersion\)return;\s*\$\('#profileDialogBody'\)\.setAttribute\('aria-busy','false'\)/);
for (const [selector, action] of [['studentRows', 'handleStudentAction'], ['staffRows', 'handleStaffAction']]) {
  assert.ok(app.includes(`$('#${selector}').addEventListener('click',(event)=>${action}(event).catch(showError))`), `${selector} must catch async row failures`);
}
console.log('Registry Batch2 profile source contract passed (no runtime/API/DB verification)');
