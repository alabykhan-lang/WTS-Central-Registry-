import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const root = new URL('../', import.meta.url);
const read = (path) => readFile(new URL(path, root), 'utf8');
const [html, app, pages, css] = await Promise.all([
  read('index.html'), read('registry/app.js'), read('registry/pages.js'), read('registry/portal.css'),
]);

assert.match(html, /data-route="registrations"[^>]*hidden/);
assert.match(html, /id="registrationsPage"[^>]*data-page="registrations"[^>]*hidden/);
assert.match(html, /id="registrationNavCount"/);
assert.match(html, /id="registrationStatus"[\s\S]*?value="pending"[\s\S]*?value="under_review"[\s\S]*?value="approved"[\s\S]*?value="rejected"/);
assert.match(html, /id="registrationRows"/);
assert.match(html, /id="registrationDialog"/);
assert.match(app, /show\('registrations',manageRegistrations\)/);
assert.match(app, /action\.startsWith\('registration\.'\) && !hasCapability\('portfolio\.manage'\)/);
assert.match(app, /registration\.approve'[\s\S]*?name="staffCategory"[\s\S]*?name="designation"[\s\S]*?name="department"[\s\S]*?name="schoolSection"[\s\S]*?name="duties"/);
assert.match(app, /registration\.reject'[\s\S]*?name="reason"[\s\S]*?minlength="8"/);
assert.match(app, /registration\.reconsider'[\s\S]*?Return to pending/);
assert.match(app, /original registration password/);
assert.doesNotMatch(app.slice(app.indexOf('function reviewRegistration'), app.indexOf('dialog.showModal();', app.indexOf('function reviewRegistration'))), /type="password"/);
for (const field of ['staffCategory', 'designation', 'department', 'schoolSection', 'duties']) {
  assert.match(app, new RegExp(`name="${field}"[^>]*required`));
}
assert.match(pages, /action === 'registration\.under_review'\) return status === 'pending'/);
assert.match(pages, /\['registration\.under_review', 'Mark under review'\]/);
assert.match(pages, /duties\.textContent = `Duties: \$\{staff\.duties\}`/);
assert.match(pages, /\['registration\.reconsider', 'Reconsider'\]/);
assert.match(pages, /new Set\(\[\.\.\.pending, \.\.\.underReview\]\.map\(\(item\) => item\.id\)\)\.size/);
assert.match(pages, /createElement\('tr'\)[\s\S]*?createElement\('span'\)[\s\S]*?textContent = registrationStatuses\.get/);
assert.match(pages, /registryRequest\('read', 'registrations', \{ status \}\)/);
assert.doesNotMatch(pages, /read\('registrations'/);
assert.match(css, /#registrationRows td \{ overflow-wrap: anywhere; \}/);

console.log('Registry registration wait-list UI contract passed');
