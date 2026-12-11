// Static source contracts only; no app execution, DOM emulation or service calls.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const pages = read('registry/pages.js');
const students = pages.slice(pages.indexOf('export async function loadStudents'), pages.indexOf('export async function loadStaff'));
test('latest request alone can replace student rows after awaiting its response', () => {
 assert.match(students, /const request = \+\+studentRequest/);
 assert.match(students, /const data = await read\('students', payload\);\s*if \(request !== studentRequest\) return;/);
 assert.match(students, /rows\?\.replaceChildren\(fragment\)/);
 assert.doesNotMatch(students, /rows\?\.append\(node\)/);
});
test('class/name filtering and deduplication precede bounded paging', () => {
 assert.match(students, /studentMatchesClass\(student.class_key, classKey\)/);
 assert.match(students, /seen.has\(student.id\)/);
 assert.match(students, /filtered.slice\(start, start \+ STUDENT_PAGE_SIZE\)/);
 assert.match(pages, /STUDENT_PAGE_SIZE = 50/);
 assert.match(students, /studentClassLabel\(student.class_key, student.class_label\)/);
});
test('only senior year selections omit the exact class restriction and keep local selection in paging identity', () => {
 assert.match(students, /const isYearSelection = \/\^ss\[123\]\$\/\.test\(classKey\)/);
 assert.match(students, /const payload = \{ search: searchVal, classKey: isYearSelection \? '' : classKey, status: statusValue \}/);
 assert.match(students, /const query = JSON\.stringify\(\{ search: searchVal, classKey, status: statusValue \}\)/);
 assert.match(students, /studentMatchesClass\(student.class_key, classKey\)/);
 const sql = read('supabase/migrations/20261209180000_registry_student_read_scope.sql');
 assert.match(sql, /v_class is null or s\.class_key=v_class/);
 assert.match(sql, /students\.stage\.read/);
 assert.match(sql, /students\.class\.read/);
});
test('counts flag the returned subset when the authorized response reaches its cap', () => {
 assert.match(students, /const subsetCaveat = data\.students\.length >= 1000 \? '[^']*returned subset[^']*' : ''/);
 assert.match(students, /setText\('#studentCount',[\s\S]*\+ subsetCaveat\)/);
});
test('capped zero-match responses keep the subset count visible and qualify emptiness', () => {
 assert.match(students, /if \(pagination\) pagination.hidden = filtered.length === 0 && data.students.length < 1000;/);
 assert.match(students, /emptyNode.textContent = data.students.length >= 1000 \? 'No matching students in returned subset; more permitted pupils may exist\. Please narrow search to try again\.' : 'No students found in your permitted scope\.';/);
 assert.match(students, /emptyNode.hidden = filtered.length > 0/);
 assert.match(students, /previous.disabled = studentPage <= 1/);
 assert.match(students, /next.disabled = studentPage >= totalPages/);
 assert.match(students, /const totalPages = Math.max\(1, Math.ceil\(filtered.length \/ STUDENT_PAGE_SIZE\)\)/);
 assert.match(students, /studentPage = Math.min\(requestedPage, totalPages\)/);
 const html = read('index.html');
 assert.match(html, /id="studentPagination"[^>]*>[\s\S]*?id="studentCount"/);
});
test('loading, empty and populated states are exclusive, errors settle loading', () => {
 assert.match(students, /emptyNode.hidden = true/);
 assert.match(students, /prompt.hidden = true/);
 assert.match(students, /finally[\s\S]*request === studentRequest/);
 assert.match(read('registry-v2.css'), /#studentEmpty\[hidden\]/);
 assert.match(read('index.html'), /id="studentPagination"/);
});
