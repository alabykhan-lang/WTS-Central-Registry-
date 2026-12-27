'use strict';

import { registryRequest, profileRequest } from './api-client.js?v=20261209b';
import { state, hasCapability, scopeText } from './state.js?v=20261212-scopefilter';
import { $, esc, labelClass, formatDate, setText } from './format.js?v=20261212-step1-display';
import { studentClassLabel, studentMatchesClass } from './student-display.js?v=20261212-step1-display';
import { dashboardGenderCards, studentGenderLabel } from './gender-display.js?v=20261213-gender';

async function read(action, payload = {}) {
  const key = `${action}:${JSON.stringify(payload)}`;
  if (state.cache.has(key)) return state.cache.get(key);
  const result = await registryRequest('read', action, payload);
  if (action === 'catalog' && result && result.classes) {
    result.classes = result.classes.filter(c => !c.class_key.includes('::'));
  }
  state.cache.set(key, result);
  return result;
}

let allocationSnapshot = null;

function clear(selector) {
  const node = $(selector);
  if (node) { while (node.firstChild) node.removeChild(node.firstChild); }
  return node;
}

function empty(node, message) {
  if (node) {
    node.textContent = message;
    node.hidden = false;
  }
}

function row(text, detail, actions = []) {
  const node = document.createElement('div');
  node.className = 'stack-row';
  const main = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = text;
  const small = document.createElement('small');
  small.textContent = detail || '';
  main.append(strong, small);
  node.append(main);
  if (actions.length) {
    const buttons = document.createElement('div');
    buttons.className = 'row-actions';
    actions.forEach((button) => buttons.append(button));
    node.append(buttons);
  }
  return node;
}

function initialsOf(name) {
  return String(name || '').trim().split(/\s+/).filter(Boolean).slice(0, 2).map((part) => part[0]).join('').toUpperCase() || '?';
}

function avatar(src, name) {
  const node = document.createElement('span');
  node.className = 'avatar-initials';
  node.setAttribute('aria-hidden', 'true');
  node.textContent = initialsOf(name);
  return node;
}

let classChipsBound = false;
function renderClassChips() {
  const host = $('#studentClassChips');
  const select = $('#studentClass');
  if (!host || !select) return;
  host.replaceChildren();
  const make = (value, label) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'class-chip' + (select.value === value ? ' is-active' : '');
    button.textContent = label;
    button.setAttribute('aria-pressed', String(select.value === value));
    button.onclick = () => {
      if (select.value === value) return;
      select.value = value;
      invalidate('students');
      loadStudents(1).catch(() => {});
    };
    host.append(button);
  };
  make('', 'All');
  [...select.options].forEach((option) => { if (option.value) make(option.value, option.textContent); });
}

const DASH_ICONS = {
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  graduate: '<path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>',
  male: '<circle cx="10" cy="14" r="6"/><path d="M14.5 9.5 21 3M15 3h6v6"/>',
  female: '<circle cx="12" cy="8" r="5"/><path d="M12 13v8M9 17h6"/>',
  unknown: '<circle cx="12" cy="12" r="10"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2-3 4M12 17h.01"/>',
  staff: '<rect width="20" height="14" x="2" y="7" rx="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>',
  suspended: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="m17 11 5 5m0-5-5 5"/>',
  students: '<path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>',
  allocations: '<rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/>',
  calendar: '<rect width="18" height="18" x="3" y="4" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>',
  clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  total: '<path d="M12 2 2 7l10 5 10-5-10-5Z"/><path d="m2 12 10 5 10-5"/><path d="m2 17 10 5 10-5"/>',
};
function dashIcon(name) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${DASH_ICONS[name] || ''}</svg>`;
}
function dashCard(icon, label, value, primary) {
  return `<article class="dash-card${primary ? ' is-primary' : ''}"><span class="dash-card-icon">${dashIcon(icon)}</span><div><span>${esc(label)}</span><strong>${esc(String(value))}</strong></div></article>`;
}
// Whole-school learner total: always the sum of the Pupils and Students cards beside it.
function dashTotalCard(total) {
  return `<article class="dash-card is-total"><span class="dash-card-icon">${dashIcon('total')}</span><div><span>Total</span><strong>${esc(String(total))}</strong><small>Pupils + Students</small></div></article>`;
}
export async function loadDashboard() {
  const metrics = clear('#dashboardMetrics');
  const termNode = clear('#dashTerm');
  const classNode = clear('#dashClasses');
  const staffNode = clear('#dashStaff');
  const linksNode = clear('#dashLinks');
  if (metrics) metrics.innerHTML = '<div class="dash-empty" style="grid-column:1/-1">Loading your school summary…</div>';
  const canStudents = hasCapability('students.school.read') || hasCapability('students.stage.read') || hasCapability('students.class.read');
  const canManageStaff = hasCapability('portfolio.manage');
  const [summary, staffData, suspendedData] = await Promise.all([
    canStudents ? read('dashboard').catch(() => null) : null,
    read('staff', { search: '', status: 'active' }).catch(() => null),
    canManageStaff ? profileRequest({ action: 'staff.list' }).catch(() => null) : null,
  ]);
  // Term and countdown from the authoritative Registry session context.
  const ac = state.context?.academicContext || {};
  const session = ac.session || 'Session unavailable';
  const term = ac.term || 'Term unavailable';
  const termText = `${session} · ${term}`;
  let countdown = '';
  if (ac.session === '2026/2027' && ac.term === '1st Term') {
    const today = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Africa/Lagos' }).format(new Date());
    const days = Math.round((Date.parse('2027-01-04T00:00:00Z') - Date.parse(`${today}T00:00:00Z`)) / 86400000);
    if (days === 0) countdown = 'Resumption is today — 2nd Term';
    else if (days > 0) countdown = `2nd Term in ${days} ${days === 1 ? 'day' : 'days'}`;
  }
  if (termNode) termNode.innerHTML = `<div><p class="panelEyebrow">CURRENT SESSION</p><h2>${esc(termText)}</h2></div>${countdown ? `<span class="dash-countdown">${dashIcon('clock')}${esc(countdown)}</span>` : ''}`;

  // Pupil totals: use the same scoped, unbounded dashboard CTE as the student directory.
  const cards = summary ? dashboardGenderCards(summary.cards) : [];
  const valueOf = (key) => cards.find((card) => card.key === key)?.value;
  const total = valueOf('active');
  const male = valueOf('male');
  const female = valueOf('female');
  const unknown = valueOf('unknown');
  const isSec = (key) => /^(jss|ss)/i.test(String(key || ''));
  const classCards = Array.isArray(summary?.classCards) ? summary.classCards : [];
  // Creche/KG/Nursery/Primary are pupils; JSS 1 to SS3 are students.
  let pupilCount = 0, studentCount = 0, hasLevelSplit = false;
  if (classCards.length) {
    hasLevelSplit = true;
    for (const item of classCards) {
      const t = Number(item.total) || 0;
      if (isSec(item.classKey)) studentCount += t; else pupilCount += t;
    }
  } else if (summary && Number.isSafeInteger(total)) {
    const stages = ['early_childhood', 'primary', 'secondary'].map(valueOf);
    if (stages.every((v) => Number.isSafeInteger(v))) {
      hasLevelSplit = true;
      pupilCount = stages[0] + stages[1]; studentCount = stages[2];
    }
  }
  // With no level breakdown in scope, the whole count sits on the Pupils card so
  // TOTAL still equals Pupils + Students.
  if (summary && Number.isSafeInteger(total) && !hasLevelSplit) { pupilCount = total; studentCount = 0; }
  const learnerTotal = hasLevelSplit ? pupilCount + studentCount : total;
  const cardHtml = [];
  if (summary && Number.isSafeInteger(learnerTotal)) cardHtml.push(dashTotalCard(learnerTotal));
  if (summary && Number.isSafeInteger(total)) {
    cardHtml.push(dashCard('users', 'Pupils', pupilCount, false));
    cardHtml.push(dashCard('students', 'Students', studentCount));
    if (Number.isSafeInteger(male)) cardHtml.push(dashCard('male', 'Males', male));
    if (Number.isSafeInteger(female)) cardHtml.push(dashCard('female', 'Females', female));
    if (Number.isSafeInteger(unknown) && unknown > 0) cardHtml.push(dashCard('unknown', 'Unknown', unknown));
  }
  const staffRows = Array.isArray(staffData?.staff) ? staffData.staff : [];
  const staffActive = staffRows.filter((item) => (item.employment_status || 'active') === 'active' && (item.registration_status || 'active') === 'active').length;
  const suspendedRows = Array.isArray(suspendedData?.staff) ? suspendedData.staff : [];
  const suspendedCount = suspendedRows.length;
  if (staffData) cardHtml.push(dashCard('staff', 'Active staff', staffActive));
  if (suspendedCount > 0) cardHtml.push(dashCard('suspended', 'Suspended staff', suspendedCount));
  if (metrics) metrics.innerHTML = cardHtml.length ? cardHtml.join('') : '<div class="dash-empty" style="grid-column:1/-1">No summary data is available for your account.</div>';

  // Per-class summary within the same permitted scope.
  // SS2/SS3: one class row each; departments only on click (breakdown).
  const groupedCards = [];
  const deptGroups = {};
  for (const item of classCards) {
    const match = String(item.classKey || '').toLowerCase().match(/^(ss[23])[-_ ]/);
    if (match) { (deptGroups[match[1]] ||= []).push(item); }
    else groupedCards.push(item);
  }
  for (const key of ['ss2', 'ss3']) {
    const parts = deptGroups[key];
    if (!parts?.length) continue;
    const sum = (field) => parts.reduce((acc, item) => acc + (Number(item[field]) || 0), 0);
    const idx = groupedCards.findIndex((item) => String(item.classKey || '').toLowerCase() > key);
    const row = { classKey: key, label: key === 'ss2' ? 'SS 2' : 'SS 3', total: sum('total'), male: sum('male'), female: sum('female'), departments: parts };
    if (idx === -1) groupedCards.push(row); else groupedCards.splice(idx, 0, row);
  }
  const maxTotal = Math.max(1, ...groupedCards.map((item) => Number(item.total) || 0));
  if (classNode) {
    if (groupedCards.length) {
      classNode.innerHTML = `<h2>Pupils and students per class</h2><p class="dash-sub">${esc(scopeText())} · ${groupedCards.length} ${groupedCards.length === 1 ? 'class' : 'classes'}</p>` +
        groupedCards.map((item) => {
          const t = Number(item.total) || 0, f = Number(item.female) || 0, m = Number(item.male) || 0;
          const secondary = isSec(item.classKey);
          const word = t === 1 ? (secondary ? 'student' : 'pupil') : (secondary ? 'students' : 'pupils');
          const main = `<strong>${esc(item.departments ? item.label : studentClassLabel(item.classKey, item.label))}</strong><span>${t} ${word} · ${m} M · ${f} F</span><div class="bar"><i style="width:${Math.max(t ? 4 : 0, Math.round((t / maxTotal) * 100))}%"></i></div>`;
          if (!item.departments) return `<div class="dash-class-row">${main}</div>`;
          const breakdown = item.departments.map((dept) => {
            const dt = Number(dept.total) || 0, df = Number(dept.female) || 0, dm = Number(dept.male) || 0;
            return `<div class="dash-class-row" style="margin-left:16px;opacity:.85"><strong>${esc(studentClassLabel(dept.classKey, dept.label))}</strong><span>${dt} students · ${dm} M · ${df} F</span></div>`;
          }).join('');
          return `<details class="dash-class-group"><summary class="dash-class-row" style="cursor:pointer;list-style:none">${main}</summary>${breakdown}</details>`;
        }).join('');
    } else {
      classNode.innerHTML = '<h2>Pupils and students per class</h2><p class="dash-sub">' + esc(summary?.mode === 'profile' ? 'You are not currently assigned a pupil or student scope.' : (summary?.message || 'No pupils or students are visible in your current scope.')) + '</p>';
    }
  }
  if (staffNode) {
    staffNode.innerHTML = '<h2>Staff summary</h2><p class="dash-sub">From the staff records visible to your account.</p>' +
      (staffData
        ? `<div class="dash-staff-list"><div class="dash-staff-row"><span>Active staff</span><strong>${staffActive}</strong></div><div class="dash-staff-row"><span>Suspended staff</span><strong>${suspendedCount}</strong></div></div>`
        : '<div class="dash-empty">Staff summary is unavailable for this account.</div>');
  }
  const links = [];
  if (canStudents) links.push(['students', 'Pupils & Students', 'Search pupil and student records, filter by class and open a profile.']);
  links.push(['staff', 'Staff', 'View the staff directory, your profile and staff account controls.']);
  if (hasCapability('allocations.school.manage')) links.push(['allocations', 'Allocations', 'See class-teacher and subject responsibilities, ready to print.']);
  if (hasCapability('academic_calendar.manage')) links.push(['calendar', 'Calendar', 'Review the official session and term, and manage term transitions.']);
  if (linksNode) linksNode.innerHTML = links.map(([route, label, text]) =>
    `<button type="button" class="dash-link" data-dashboard-route="${route}"><span class="dash-card-icon">${dashIcon(route)}</span><span><b>${esc(label)}</b><small>${esc(text)}</small></span></button>`).join('');
  linksNode?.querySelectorAll('[data-dashboard-route]').forEach((button) => {
    button.addEventListener('click', () => window.RegistryApp?.loadRoute(button.dataset.dashboardRoute));
  });
}

function registryLevelWord(classKey) {
  const key = String(classKey || '').toLowerCase();
  if (!key) return 'pupils & students';
  return /^(jss|ss)/.test(key) ? 'students' : 'pupils';
}
const STUDENT_PAGE_SIZE = 50;
let studentRequest = 0;
let studentPage = 1;
let studentQuery = '';

export async function loadStudents(page = 1) {
  const request = ++studentRequest;
  // Snapshot controls before any await; newer searches supersede this request.
  const select = $('#studentClass');
  const classKey = select?.value || '';
  const searchVal = $('#studentSearch')?.value?.trim() || '';
  const statusValue = $('#studentStatus')?.value ?? 'active';
  // SQL class filtering is exact; year choices need authorized streams too.
  const isYearSelection = /^ss[123]$/.test(classKey);
  const payload = { search: searchVal, classKey: isYearSelection ? '' : classKey, status: statusValue };
  const query = JSON.stringify({ search: searchVal, classKey, status: statusValue });
  studentPage = query === studentQuery ? Math.max(1, Number(page) || 1) : 1;
  studentQuery = query;
  const requestedPage = studentPage;
  const prompt = $('#studentPrompt');
  const results = $('#studentResults');
  const emptyNode = $('#studentEmpty');
  const pagination = $('#studentPagination');
  const rows = $('#studentRows');
  if (prompt) { prompt.hidden = false; prompt.querySelector('h3').textContent = 'Student records are loading'; }
  if (results) { results.hidden = true; results.setAttribute('aria-busy', 'true'); }
  if (emptyNode) emptyNode.hidden = true;
  if (pagination) pagination.hidden = true;
  const canManageSchool = hasCapability('students.school.manage');
  const classScopes = state.context?.entitlements?.classScopes || [];
  const canEdit = (student) => canManageSchool || (hasCapability('students.class.manage') && classScopes.includes(student.class_key));
  const canProfile = (student) => canEdit(student) || hasCapability('portfolio.manage');
  const nNode = $('#newStudentButton'); if (nNode) nNode.hidden = !(canManageSchool || (hasCapability('students.class.manage') && classScopes.length));
  try {
    const catalog = await read('catalog').catch(() => null);
    if (request !== studentRequest) return;
    if (select && catalog?.classes) {
      const entitlements = state.context?.entitlements || {};
      const canReadClass = (item) => hasCapability('students.school.read')
        || (hasCapability('students.stage.read') && entitlements.stageScopes?.includes(item.stage_code))
        || (hasCapability('students.class.read') && entitlements.classScopes?.includes(item.class_key));
      const permittedClasses = catalog.classes.filter(item => item.is_active !== false && canReadClass(item));
      const permittedKeys = new Set(permittedClasses.map(item => item.class_key));
      [...select.options].forEach(option => { if (option.value && !permittedKeys.has(option.value)) option.remove(); });
      const existing = new Set([...select.options].map(option => option.value));
      permittedClasses.forEach(item => {
        if (!existing.has(item.class_key)) {
          select.append(new Option(studentClassLabel(item.class_key, item.display_name), item.class_key));
          existing.add(item.class_key);
        }
      });
      [...select.options].forEach(option => { if (option.value) option.textContent = studentClassLabel(option.value, option.textContent); });
    }
    renderClassChips();
    const data = await read('students', payload);
    if (request !== studentRequest) return;
    if (!Array.isArray(data.students)) throw new Error('STUDENT_RESPONSE_INVALID');
    const seen = new Set();
    const term = searchVal.toLocaleLowerCase();
    // Narrow only the already-authorized response; never widen server scope.
    const filtered = data.students.filter(student => {
      if (!student.id || seen.has(student.id)) return false;
      if (!studentMatchesClass(student.class_key, classKey)) return false;
      if (term && !`${student.name || ''} ${student.admno || ''}`.toLocaleLowerCase().includes(term)) return false;
      const lifecycle = student.lifecycle_status || (student.archived ? 'archived' : 'active');
      if (statusValue === 'active' ? Boolean(student.archived) : statusValue && statusValue !== lifecycle && !(statusValue === 'archived' && student.archived)) return false;
      seen.add(student.id);
      return true;
    });
    filtered.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')) || String(a.id).localeCompare(String(b.id)));
    const totalPages = Math.max(1, Math.ceil(filtered.length / STUDENT_PAGE_SIZE));
    studentPage = Math.min(requestedPage, totalPages);
    const start = (studentPage - 1) * STUDENT_PAGE_SIZE;
    const fragment = document.createDocumentFragment();
    filtered.slice(start, start + STUDENT_PAGE_SIZE).forEach(student => {
    const node = document.createElement('tr');
    
    const person = document.createElement('td');
    const wrap = document.createElement('div');
    wrap.className = 'person-cell';
    const names = document.createElement('div');
    names.innerHTML = `<strong>${esc(student.name)}</strong><small>${esc(studentClassLabel(student.class_key, student.class_label))} · ${esc(studentGenderLabel(student.gender))}</small>`;
    wrap.append(avatar(student.photo, student.name), names);
    person.append(wrap);
    node.append(person);
    node.insertAdjacentHTML('beforeend', `<td class="admno">${esc(student.admno || 'Pending')}</td><td><span class="badge ${student.archived ? 'archived' : 'active'}">${esc(student.lifecycle_status || (student.archived ? 'archived' : 'active'))}</span></td><td></td>`);
    if (canProfile(student)) {
      const actions = document.createElement('div');
      actions.className = 'row-actions';
      const profile = document.createElement('button');
      profile.type = 'button';
      profile.className = 'ghost';
      profile.textContent = 'Profile';
      profile.dataset.studentAction = 'profile';
      profile.dataset.studentId = student.id;
      actions.append(profile);
      if (canEdit(student)) {
        const edit = document.createElement('button');
        edit.type = 'button';
        edit.className = 'ghost';
        edit.textContent = student.archived ? 'Restore' : 'Edit';
        edit.dataset.studentAction = student.archived ? 'restore' : 'edit';
        edit.dataset.studentId = student.id;
        actions.append(edit);
        if (!student.archived) {
          const archive = document.createElement('button');
          archive.type = 'button';
          archive.className = 'ghost';
          archive.textContent = 'Archive';
          archive.dataset.studentAction = 'archive';
          archive.dataset.studentId = student.id;
          actions.append(archive);
        }
      }
      node.lastElementChild.append(actions);
    }
    fragment.append(node);
    });
    // Atomic replacement after the await, never append into an older result set.
    rows?.replaceChildren(fragment);
    if (prompt) prompt.hidden = true;
    if (results) results.hidden = false;
    if (emptyNode) { emptyNode.textContent = data.students.length >= 1000 ? 'No matching pupils or students in the returned subset; more permitted records may exist. Narrow the search to try again.' : 'No pupils or students found in your permitted scope.'; emptyNode.hidden = filtered.length > 0; }
    const subsetCaveat = data.students.length >= 1000 ? ' · Counts cover the returned subset only; more permitted records may exist.' : '';
    setText('#studentCount', (filtered.length ? `${start + 1}–${Math.min(start + STUDENT_PAGE_SIZE, filtered.length)} of ${filtered.length} ${registryLevelWord(classKey)} · Page ${studentPage} of ${totalPages}` : `0 ${registryLevelWord(classKey)}`) + subsetCaveat);
    if (pagination) pagination.hidden = filtered.length === 0 && data.students.length < 1000;
    const previous = $('#studentPrevious');
    const next = $('#studentNext');
    if (previous) { previous.disabled = studentPage <= 1; previous.onclick = () => loadStudents(studentPage - 1).catch(() => {}); }
    if (next) { next.disabled = studentPage >= totalPages; next.onclick = () => loadStudents(studentPage + 1).catch(() => {}); }
  } catch (error) {
    if (request !== studentRequest) return;
    rows?.replaceChildren();
    if (prompt) prompt.hidden = true;
    if (results) results.hidden = false;
    if (emptyNode) { emptyNode.textContent = 'Student records could not be loaded. Please click Search to try again.'; emptyNode.hidden = false; }
    throw error;
  } finally {
    if (request === studentRequest) results?.setAttribute('aria-busy', 'false');
  }
}

let staffRequest = 0;
export async function loadStaff() {
  const request = ++staffRequest;
  const context = state.context;
  const manage = hasCapability('portfolio.manage');
  $('#staffStatusFilter').hidden = !manage;
  const suspended = manage && $('#staffStatus').value === 'suspended';
  const search = $('#staffSearch').value.trim();
  clear('#staffRows');
  setText('#staffCount', 'Loading staff…');
  let data;
  try {
    data = suspended ? await profileRequest({action:'staff.list'})
      : await registryRequest('read', 'staff', {search, status:'active'});
    if (suspended) {
      if (data.allowed === false) throw new Error('REGISTRY_CAPABILITY_DENIED');
      const term = search.toLowerCase();
      data.staff = (data.staff || []).filter(item =>
        `${item.full_name} ${item.staff_number || ''}`.toLowerCase().includes(term));
    }
  } catch (error) {
    if (request !== staffRequest || context !== state.context) return;
    setText('#staffCount', 'Could not load staff. Select Search to retry.');
    throw error;
  }
  if (request !== staffRequest || context !== state.context) return;
  const directory = $('#staffDirectoryCard');
  if (directory) directory.hidden = Boolean(data.selfOnly);
  const rows = clear('#staffRows');
  const emptyNode = $('#staffEmpty');
  if (emptyNode) emptyNode.hidden = Boolean(data.staff?.length);
  setText('#staffCount', `${(data.staff || []).length} staff member(s) — tap to expand or collapse`);
  if (!data.staff?.length) empty(rows, 'No staff records in your permitted scope.');
  data.staff.forEach((staff) => {
    const node = document.createElement('tr');
    if (hasCapability('portfolio.manage')) { node.className = 'clickable-row'; node.dataset.staffAction = 'profile'; node.dataset.staffId = staff.staff_id || staff.id; node.title = 'Open profile'; }
    const person = document.createElement('td');
    const wrap = document.createElement('div');
    wrap.className = 'person-cell';
    const names = document.createElement('div');
    names.innerHTML = `<strong>${esc(staff.full_name)}</strong><small>${esc(staff.staff_number || '')}</small>`;
    if (staff.duties) {
      const duties = document.createElement('small');
      duties.className = 'staff-duties';
      duties.textContent = `Duties: ${staff.duties}`;
      names.append(duties);
    }
    wrap.append(avatar(staff.photo, staff.full_name), names);
    person.append(wrap);
    node.append(person);
    node.insertAdjacentHTML('beforeend', `<td>${esc(staff.designation || staff.staff_category || 'Staff')}</td><td>${esc(staff.phone || staff.email || 'Not supplied')}</td><td><span class="badge ${!suspended && staff.employment_status === 'active' ? 'active' : 'archived'}">${esc(suspended ? 'Suspended' : staff.employment_status || staff.registration_status)}</span></td><td></td>`);
    if (hasCapability('portfolio.manage')) {
      const action = document.createElement('button');
      action.type = 'button';
      action.className = 'ghost';
      action.textContent = 'Open profile';
      action.dataset.staffAction = 'profile';
      action.dataset.staffId = staff.staff_id || staff.id;
      node.lastElementChild.append(action);
    }
    rows?.append(node);
  });
  if (suspended) return;
  const self = data.self || (data.staff || []).find((item) => item.central_person_id === state.context?.actor?.personId);
  if (self) {
    $('#selfPhone').value = self.phone || '';
    $('#selfWhatsapp').value = self.whatsapp_number || '';
    $('#selfAddress').value = self.address || '';
    $('#selfEmergency').value = self.emergency_contact || '';
    const preview = $('#selfPhotoPreview');
    if (preview) preview.src = self.photo || '/public-school-logo.webp';
    setText('#signatureStatus', self.signature_path ? 'Signature uploaded' : 'No signature uploaded.');
  }
}

const registrationStatuses = new Map([
  ['pending', 'Pending'], ['under_review', 'Under review'], ['approved', 'Approved'], ['rejected', 'Rejected'],
]);
let registrationListRequest = 0;
let registrationCountRequest = 0;

export function setRegistrationCount(count) {
  const badge = $('#registrationNavCount');
  const tab = badge?.closest('button');
  if (!badge || !tab) return;
  badge.textContent = count ?? '';
  badge.hidden = count == null;
  if (count == null) tab.removeAttribute('aria-label');
  else tab.setAttribute('aria-label', `Registrations (${count} awaiting review)`);
}

export function clearRegistrationRows() {
  ++registrationListRequest;
  $('#registrationRows')?.replaceChildren();
  const table = $('#registrationTable');
  const message = $('#registrationEmpty');
  if (table) table.hidden = true;
  if (message) { message.textContent = ''; message.hidden = true; }
  $('#registrationResults')?.setAttribute('aria-busy', 'false');
}

async function readRegistrationStatus(status) {
  // Keep applicant data out of the general route cache.
  const data = await registryRequest('read', 'registrations', { status });
  if (!Array.isArray(data?.registrations)) throw new Error('REGISTRATION_LIST_INVALID');
  return data.registrations.filter((item) => item?.registration_status === status && typeof item.id === 'string' && item.id);
}

export async function loadRegistrationCount() {
  const request = ++registrationCountRequest;
  const context = state.context;
  if (!hasCapability('portfolio.manage')) { setRegistrationCount(null); return; }
  const current = () => request === registrationCountRequest && context === state.context && hasCapability('portfolio.manage');
  try {
    const [pending, underReview] = await Promise.all(['pending', 'under_review'].map(readRegistrationStatus));
    if (current()) setRegistrationCount(new Set([...pending, ...underReview].map((item) => item.id)).size);
  } catch {
    if (current()) setRegistrationCount(null);
  }
}

export function canReviewRegistration(item, action) {
  if (!hasCapability('portfolio.manage') || typeof item?.id !== 'string' || !item.id) return false;
  const status = item.registration_status;
  if (action === 'registration.under_review') return status === 'pending';
  if (action === 'registration.reconsider') return status === 'rejected';
  return ['registration.approve', 'registration.reject'].includes(action) && ['pending', 'under_review'].includes(status);
}

function renderRegistrationRow(item) {
  const tr = document.createElement('tr');
  const status = document.createElement('span');
  status.className = 'badge ' + (item.registration_status === 'approved' ? 'active' : 'archived');
  status.textContent = registrationStatuses.get(item.registration_status);
  for (const value of [[item.title, item.full_name].filter(Boolean).join(' ') || 'Name not supplied', item.email || 'No email', formatDate(item.submitted_at), status]) {
    tr.insertCell().append(value);
  }
  const actions = document.createElement('div');
  actions.className = 'row-actions';
  if (item.registration_status === 'rejected' && item.rejection_reason) {
    const reason = document.createElement('small');
    reason.textContent = `Reason: ${item.rejection_reason}`;
    actions.append(reason);
  }
  for (const [action, label] of [
    ['registration.under_review', 'Mark under review'],
    ['registration.approve', 'Approve'],
    ['registration.reject', 'Reject'], ['registration.reconsider', 'Reconsider'],
  ]) {
    if (!canReviewRegistration(item, action)) continue;
    const button = document.createElement('button');
    button.className = action === 'registration.approve' ? 'primary' : 'ghost';
    button.type = 'button';
    button.textContent = label;
    button.onclick = () => window.RegistryApp.reviewRegistration(item, action);
    actions.append(button);
  }
  tr.insertCell().append(actions);
  return tr;
}

export async function loadRegistrations() {
  clearRegistrationRows();
  if (!hasCapability('portfolio.manage') || state.route !== 'registrations') return;
  const request = registrationListRequest;
  const context = state.context;
  const current = () => request === registrationListRequest && context === state.context && state.route === 'registrations' && hasCapability('portfolio.manage');
  const selected = $('#registrationStatus').value;
  const status = registrationStatuses.has(selected) ? selected : 'pending';
  const results = $('#registrationResults');
  const message = $('#registrationEmpty');
  results.setAttribute('aria-busy', 'true');
  empty(message, 'Loading registrations…');
  try {
    const items = await readRegistrationStatus(status);
    if (!current()) return;
    if (!items.length) {
      empty(message, `No ${registrationStatuses.get(status).toLowerCase()} registrations.`);
      return;
    }
    message.hidden = true;
    $('#registrationRows').append(...items.map(renderRegistrationRow));
    $('#registrationTable').hidden = false;
  } catch (error) {
    if (!current()) return;
    if (error.status === 401 || error.status === 403) {
      ++registrationCountRequest;
      setRegistrationCount(null);
    }
    empty(message, 'Could not load registrations. Select Refresh to try again.');
    throw error;
  } finally {
    if (current()) results.setAttribute('aria-busy', 'false');
  }
}

export async function loadAllocations() {
  const [catalog, data] = await Promise.all([read('catalog'), read('allocations')]);
  allocationSnapshot = { catalog, data };
  setText('#allocationContext', `${data.current?.academic_session || '—'} · ${data.current?.term || '—'} — Primary: up to two class teachers cover all subjects. Secondary: class teacher and/or subject teachers.`);
  const canManageSchool = hasCapability('allocations.school.manage');
  
  const reportSelect = $('#responsibilityClass');
  if (reportSelect && reportSelect.options.length <= 1) (catalog.classes || []).filter((item) => item.is_active !== false).forEach((item) => reportSelect.append(new Option(labelClass(item.class_key, item.display_name), item.class_key)));
  renderSelectedResponsibilities(reportSelect?.value || '');
}

export function renderSubjects(subjects, classKey) {
  const node = clear('#subjectChoices');
  if ($('#subjectChoicesFieldset')) $('#subjectChoicesFieldset').hidden = !classKey;
  const filtered = subjects.filter((item) => !classKey || item.class_key === classKey);
  if (!filtered.length) {
    empty(node, 'Choose a class to see its active subjects.');
    return;
  }
  filtered.forEach((item) => {
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.value = item.subject_index;
    label.append(input, document.createTextNode(item.subject_name || `Subject ${item.subject_index}`));
    node?.append(label);
  });
}

export function renderSelectedResponsibilities(classKey) {
  const target = clear('#allocationRows');
  const classPrint = $('#printClassResponsibilities');
  const subjectPrint = $('#printSubjectResponsibilities');
  if (classPrint) classPrint.disabled = !classKey;
  if (subjectPrint) subjectPrint.disabled = !classKey;
  if (!classKey || !allocationSnapshot) {
    if (target) {
      target.className = 'responsibility-sheet-placeholder';
      target.innerHTML = '<img src="/public-school-logo.webp" alt=""><p>Select a class to view its current responsibilities.</p>';
    }
    return;
  }
  const { catalog, data } = allocationSnapshot;
  const current = data.current || {};
  const isCurrent = (item) => item.allocation_status === 'active' && item.academic_session === current.academic_session && item.term_name === current.term && item.class_key === classKey;
  const classes = (data.classAllocationHistory || data.classAllocations || []).filter(isCurrent);
  const subjects = (data.subjectAllocationHistory || data.subjectAllocations || []).filter(isCurrent);
  const main = classes.find((item) => item.responsibility === 'class_teacher');
  const assistants = classes.filter((item) => item.responsibility === 'assistant_class_teacher');
  const className = labelClass(classKey, (catalog.classes || []).find((item) => item.class_key === classKey)?.display_name);
  const classObj = (catalog.classes || []).find(c => c.class_key === classKey);
  const isSecondary = classObj && classObj.stage_code === 'secondary';
  const classRows = isSecondary
    ? `<tr><td>Class Teacher</td><td>${esc(main?.full_name || 'Not assigned')}</td></tr>${assistants.map((item, index) => `<tr><td>Assistant${assistants.length > 1 ? ` ${index + 1}` : ''}</td><td>${esc(item.full_name || 'Not assigned')}</td></tr>`).join('')}`
    : `<tr><td>Class Teacher 1</td><td>${esc(main?.full_name || 'Not assigned')}</td></tr><tr><td>Class Teacher 2</td><td>${esc(assistants[0]?.full_name || 'Not assigned')}</td></tr>`;
  const subjectRows = subjects.length
    ? subjects.slice().sort((a, b) => String(a.subject_name || '').localeCompare(String(b.subject_name || ''))).map((item) => `<tr><td>${esc(item.subject_name || `Subject ${item.subject_index}`)}</td><td>${esc(item.full_name || 'Not assigned')}</td></tr>`).join('')
    : '<tr><td colspan="2" class="empty-inline">No subject teachers assigned.</td></tr>';
  const classTeacherNames = [main?.full_name, ...assistants.map((item) => item.full_name)].filter(Boolean);
  const primarySubjects = (catalog.subjects || []).filter((item) => item.class_key === classKey && item.active !== false).sort((a, b) => Number(a.subject_index) - Number(b.subject_index));
  const primaryCoverageRows = primarySubjects.length
    ? primarySubjects.map((item) => `<tr><td>${esc(item.subject_name || `Subject ${item.subject_index}`)}</td><td>${esc(classTeacherNames.length ? classTeacherNames.join(', ') : 'Not assigned — assign a class teacher')}</td></tr>`).join('')
    : '<tr><td colspan="2" class="empty-inline">No active subjects for this class.</td></tr>';
  const canManage = hasCapability('allocations.school.manage');
  target.className = 'official-responsibility-sheet';
  target.dataset.classKey = classKey;
    target.innerHTML = `<header><img src="/public-school-logo.webp" alt="School logo"><div><small>WAY TO SUCCESS STANDARD SCHOOLS · EJIGBO</small><h2>${esc(className)} Responsibilities</h2><p>${esc(current.academic_session || '')} · ${esc(current.term || '')}</p></div></header><section data-print-section="class"><h3>Class responsibilities</h3><table class="responsibility-table"><thead><tr><th>Responsibility</th><th>Assigned staff</th></tr></thead><tbody>${classRows}</tbody></table></section>${isSecondary ? `<section data-print-section="subjects"><h3>Subject teachers</h3><table class="responsibility-table"><thead><tr><th>Subject</th><th>Assigned teacher</th></tr></thead><tbody>${subjectRows}</tbody></table></section>` : `<section data-print-section="subjects"><h3>Subjects — covered by the class teacher(s)</h3><p class="muted small">Primary classes (Creche–Primary 5) have no subject teachers. The class teacher(s) handle all subjects automatically.</p><table class="responsibility-table"><thead><tr><th>Subject</th><th>Covered by class teacher(s)</th></tr></thead><tbody>${primaryCoverageRows}</tbody></table></section>`}`;
  if (canManage) {
    const controls = document.createElement('div');
    controls.className = 'responsibility-admin-actions no-print';
    [...classes, ...subjects].forEach((item) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ghost';
      button.textContent = `Remove ${item.subject_name || item.responsibility?.replace(/_/g, ' ')}`;
      button.onclick = () => window.RegistryApp.endAllocation(item, item.subject_name ? 'allocations.subject.end' : 'allocations.class.end');
      controls.append(button);
    });
    target.append(controls);
  }
}

export function printResponsibilities(type) {
  const sheet = $('#allocationRows');
  if (!sheet?.dataset.classKey) return;
  const label = type === 'subjects' ? 'subject teachers' : 'class responsibility';
  if (!window.confirm(`Print ${label} for the selected class?`)) return;
  document.body.dataset.printResponsibility = type;
  window.print();
  delete document.body.dataset.printResponsibility;
}

export async function loadCalendar() {
  const data = await read('calendar');
  const current = data.current || {};
  const session = current.academic_session || '';
  const currentTerm = current.term || '';
  const canManage = hasCapability('academic_calendar.manage');
  setText('#calendarCurrent', `${session || '\u2014'} \u00b7 ${currentTerm || '\u2014'}`);
  const warning = clear('#calendarWarnings');
  (data.configurationWarnings || []).forEach((item) => {
    const node = document.createElement('div');
    node.className = 'warning';
    node.textContent = item.message;
    warning?.append(node);
  });

  const termNames = ['1st Term', '2nd Term', '3rd Term'];
  const rows = data.terms || [];
  const doTransition = async (payload, question) => {
    if (!window.confirm(question)) return;
    try {
      await window.RegistryApp.write('calendar.transition', { ...payload, reason: 'Approved handover', confirmed: true });
    } catch (error) { /* write() already reports the error */ }
  };

  // Current session with its terms
  const currentTitle = $('#currentSessionTitle');
  if (currentTitle) currentTitle.textContent = session ? `${session} (current session)` : 'Current session';
  const termList = clear('#calendarCurrentTerms');
  termNames.forEach((name, index) => {
    const found = rows.find((t) => t.academic_session === session && t.term_name === name);
    const isCurrent = name === currentTerm;
    const status = found ? found.term_status : 'not started';
    const actions = [];
    if (canManage && isCurrent && index < termNames.length - 1) {
      const next = termNames[index + 1];
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'primary';
      button.textContent = `Carry forward to ${next}`;
      button.onclick = () => doTransition(
        { sourceSession: session, sourceTerm: name, targetSession: session, targetTerm: next },
        `Carry ${session} ${name} forward to ${next}?`
      );
      actions.push(button);
    }
    termList?.append(row(name, `${status}${isCurrent ? ' \u00b7 current' : ''}`, actions));
  });

  // Separate move to next session
  const nextSession = session ? session.replace(/^(\d{4})\/(\d{4})$/, (_, a, b) => `${Number(a) + 1}/${Number(b) + 1}`) : '';
  const moveText = $('#sessionMoveText');
  if (moveText) moveText.textContent = nextSession ? `Start ${nextSession} (1st Term) when ${session} is complete.` : '';
  const moveAction = clear('#sessionMoveAction');
  const moveCard = $('#transitionCard');
  if (moveCard) moveCard.hidden = !canManage || !nextSession;
  if (canManage && nextSession && moveAction) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'primary';
    button.textContent = `Move forward to ${nextSession}`;
    button.onclick = () => doTransition(
      { sourceSession: session, sourceTerm: currentTerm || '3rd Term', targetSession: nextSession, targetTerm: '1st Term' },
      `Close ${session} and move forward to ${nextSession}?`
    );
    moveAction.append(button);
  }

  // Past sessions: sessions only, no terms
  const past = clear('#calendarTerms');
  const seen = new Set();
  rows.forEach((term) => {
    if (term.academic_session === session || seen.has(term.academic_session)) return;
    seen.add(term.academic_session);
  });
  [...seen].sort().reverse().forEach((name) => past?.append(row(name, 'closed')));
  if (!seen.size && past) past.textContent = 'No past sessions yet.';
}

export function invalidate(action) {
  for (const key of state.cache.keys()) if (key.startsWith(`${action}:`)) state.cache.delete(key);
}






