// Run with Playwright installed (or NODE_PATH pointing at its node_modules).
// All traffic, including the static shell, is served from local fixtures.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const { chromium } = createRequire(import.meta.url)('playwright');
const browser = await chromium.launch();
try {
  for (const manage of [false, true]) {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 }, serviceWorkers: 'block' });
    page.setDefaultTimeout(4000);
    const errors = [], writes = [], reads = [];
    page.on('pageerror', e => errors.push(e.message));
    const applicant = { id: 'applicant', full_name: 'Fixture <b>Teacher</b>', email: 'long.applicant.address.for.mobile.view@example.invalid', submitted_at: '2026-12-26', registration_status: 'pending' };
    const role = { staffCategory: 'teaching', designation: 'Teacher', department: 'Arts', schoolSection: 'Primary', duties: 'Lead <b>art club</b>' };
    const staff = [];
    await page.route('**/*', route => {
      const request = route.request();
      const { origin, pathname } = new URL(request.url());
      if (origin !== 'https://fixture.invalid') return route.abort();
      if (!pathname.startsWith('/api/')) {
        const path = fileURLToPath(new URL('..' + (pathname === '/' ? '/index.html' : pathname), import.meta.url));
        return existsSync(path) ? route.fulfill({ path }) : route.abort();
      }
      const { action, kind, payload } = request.postDataJSON() || {};
      const reply = data => route.fulfill({ json: { ok: true, ...data } });
      if (pathname === '/api/registry-session') return reply({ actor: { fullName: 'Fixture User' }, entitlements: { capabilities: manage ? ['portfolio.manage','staff.school.read','students.school.read','allocations.school.manage','academic_calendar.manage'] : ['staff.school.read'] } });
      if (action === 'registrations') {
        reads.push(payload.status);
        return reply({ registrations: payload.status === applicant.registration_status ? [applicant] : [] });
      }
      if (kind === 'write') {
        writes.push({ action, payload });
        applicant.registration_status = { 'registration.under_review': 'under_review', 'registration.reject': 'rejected', 'registration.reconsider': 'pending', 'registration.approve': 'approved' }[action];
        if (payload.reason) applicant.rejection_reason = payload.reason;
        if (action === 'registration.approve') staff.push({ staff_id: 'staff', full_name: applicant.full_name, ...payload, employment_status: 'active' });
        return reply({});
      }
      return reply({ staff, cards: {}, classCards: [], classes: [] });
    });
    await page.goto('https://fixture.invalid/');
    const $ = selector => page.locator(selector);
    const tab = $('[data-route="registrations"]');
    await $('#registryShell').waitFor();
    if (!manage) {
      await page.evaluate(() => window.RegistryApp.loadRoute('registrations'));
      assert.equal(await tab.isVisible(), false);
      assert.deepEqual(reads, []);
      assert.deepEqual(errors, []);
      await page.close();
      continue;
    }
    const badge = count => $(`#registrationNavCount:text-is("${count}")`).waitFor();
    const button = name => $('#registrationRows').getByRole('button', { name, exact: true });
    const filter = status => $('#registrationStatus').selectOption(status);
    const submit = () => $('#registrationDialogSubmit').click();
    const check = async (name, selector) => {
      const geometry = await $(selector).evaluate(node => {
        window.scrollTo(0, document.body.scrollHeight);
        const dock = document.querySelector('.wts-module-dock');
        return { overflow: Math.max(document.documentElement.scrollWidth - innerWidth, node.scrollWidth - node.clientWidth), clearance: dock.getBoundingClientRect().top - node.getBoundingClientRect().bottom };
      });
      console.log(name, geometry);
      if (process.env.REGISTRY_SHOTS) await page.screenshot({ path: `${process.env.REGISTRY_SHOTS}/${name}.png` });
      assert.equal(geometry.overflow, 0);
      assert.ok(geometry.clearance >= 24);
    };
    await badge(1);
    await tab.click();
    await button('Mark under review').waitFor();
    await check('waiting-list', '#registrationRows');
    assert.equal(await $('#registrationRows b').count(), 0);
    await button('Mark under review').click();
    await submit();
    await $('#registrationEmpty:text-is("No pending registrations.")').waitFor();
    await badge(1);
    await filter('under_review');
    await button('Reject').click();
    assert.equal(await button('Mark under review').count(), 0);
    await $('[name="reason"]').fill('        ');
    await submit();
    assert.equal(writes.length, 1);
    await $('[name="reason"]').fill('Review <b>required</b>');
    await submit();
    await badge(0);
    await filter('rejected');
    await button('Reconsider').click();
    assert.equal(await $('#registrationRows b').count(), 0);
    await submit();
    await badge(1);
    await filter('pending');
    await button('Approve').click();
    await check('approval', '#registrationDialog');
    assert.equal(await $('#registrationDialog :required').count(), 5);
    await $('[name="staffCategory"]').selectOption(role.staffCategory);
    for (const [field, value] of Object.entries(role).slice(1)) await $(`[name="${field}"]`).fill(value);
    await $('[name="duties"]').fill('    ');
    await submit();
    assert.equal(writes.length, 3);
    await $('[name="duties"]').fill(role.duties);
    await $('#registrationForm').evaluate(form => { form.requestSubmit(); form.requestSubmit(); });
    await badge(0);
    await filter('approved');
    await $('#registrationRows tr').waitFor();
    assert.equal(await $('#registrationRows button').count(), 0);
    assert.deepEqual(writes.map(w => w.action), ['registration.under_review','registration.reject','registration.reconsider','registration.approve']);
    const { registrationId, requestId, ...fields } = writes.at(-1).payload;
    assert.equal(registrationId, applicant.id);
    assert.ok(requestId);
    assert.deepEqual(fields, role);
    await $('[data-route="staff"]').click();
    await $('#staffDirectoryDetails summary').click();
    await $('.staff-duties').waitFor();
    assert.equal(await $('.staff-duties').textContent(), `Duties: ${role.duties}`);
    assert.equal(await $('.staff-duties b').count(), 0);
    await check('staff-duties', '.staff-duties');
    assert.deepEqual(errors, []);
    await page.close();
  }
} finally { await browser.close(); }
