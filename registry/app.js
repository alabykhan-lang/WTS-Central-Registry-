'use strict';

import { sessionRequest, getSession, registryRequest, uploadSignature, uploadPhoto, profileRequest } from './api-client.js?v=20261209b';
import { state, resetCache, hasCapability, scopeText } from './state.js?v=20261212-scopefilter';
import { $, $$, esc, requestId, toast } from './format.js?v=20261212-step1-display';
import * as pages from './pages.js?v=20261226-waitlist';
import { studentClassLabel } from './student-display.js?v=20261212-step1-display';

const titles={dashboard:'Dashboard',students:'Pupils & Students',staff:'Staff',registrations:'Registrations',allocations:'Allocations',calendar:'Calendar'};
let pendingAllocationEnd=null;
let activeProfile=null;
let profileRequestVersion=0;
function closeProfileDialog(){profileRequestVersion++;activeProfile=null;$('#profileDialog').close();}

// Missing projection keys are unavailable, not evidence of missing school data.
function profileRecordedValue(record,key){
  if(!record || !Object.prototype.hasOwnProperty.call(record,key))return 'Unavailable';
  const value=record[key];
  if(value===null || value===undefined || String(value).trim()==='')return 'Not recorded';
  return String(value);
}

const SSO_TRANSACTION_KEY='wts_central_registry_pkce_transaction';
const SSO_RECOVERY_KEY='wts_central_registry_sso_recovery';
const SSO_CLIENT_ID='central_registry';
const DEFAULT_SSO_PORTAL_ORIGIN='https://wts-school-platform.vercel.app';
function trustedPortalOrigin(value){
  try{
    const parsed=new URL(String(value || DEFAULT_SSO_PORTAL_ORIGIN));
    const host=parsed.hostname.toLowerCase();
    const approved=parsed.protocol==='https:' && (host==='portal.waytosuccessschools.com' || host==='waytosuccessschools.vercel.app' || host==='wts-school-platform.vercel.app' || /^wts-school-platform-[a-z0-9-]+\.vercel\.app$/.test(host));
    return approved?parsed.origin:DEFAULT_SSO_PORTAL_ORIGIN;
  }catch{return DEFAULT_SSO_PORTAL_ORIGIN;}
}
let requestedPortalOrigin='';
try{requestedPortalOrigin=new URLSearchParams(window.location.search).get('portal_origin') || '';}catch{}
const SSO_PORTAL_ORIGIN=trustedPortalOrigin(requestedPortalOrigin || window.WTS_CONFIG?.portalOrigin || window.WTS_PORTAL_ORIGIN);
const SSO_REGISTRY_ORIGIN=String(window.WTS_REGISTRY_ORIGIN || 'https://wts-central-registry.vercel.app').replace(/\/$/,'');
const SSO_REDIRECT_URI=`${SSO_REGISTRY_ORIGIN}/`;

function base64Url(bytes){let binary='';for(const byte of bytes)binary+=String.fromCharCode(byte);return btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function randomToken(){const bytes=new Uint8Array(32);crypto.getRandomValues(bytes);return base64Url(bytes);}
async function codeChallenge(verifier){const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier));return base64Url(new Uint8Array(digest));}
function ssoCookieGet(key){try{const prefix=encodeURIComponent(key)+'=';const part=document.cookie.split('; ').find((item)=>item.indexOf(prefix)===0);return part?decodeURIComponent(part.slice(prefix.length)):'';}catch{return '';}}
function ssoCookieSet(key,value){try{document.cookie=`${encodeURIComponent(key)}=${encodeURIComponent(value)}; Max-Age=300; Path=/; Secure; SameSite=Lax`;}catch{}}
function ssoCookieRemove(key){try{document.cookie=`${encodeURIComponent(key)}=; Max-Age=0; Path=/; Secure; SameSite=Lax`;}catch{}}
function ssoStoreGet(key){
  try{const value=sessionStorage.getItem(key);if(value)return value;}catch{}
  try{const value=localStorage.getItem(key);if(value)return value;}catch{}
  return ssoCookieGet(key);
}
function ssoStoreSet(key,value){
  try{sessionStorage.setItem(key,value);}catch{}
  try{localStorage.setItem(key,value);}catch{}
  ssoCookieSet(key,value);
}
function ssoStoreRemove(key){
  try{sessionStorage.removeItem(key);}catch{}
  try{localStorage.removeItem(key);}catch{}
  ssoCookieRemove(key);
}
function saveSsoTransaction(transaction){
  if(transaction?.verifier) ssoStoreSet('wts_pkce_verifier', transaction.verifier);
  if(transaction?.state) ssoStoreSet('wts_pkce_state', transaction.state);
  if(transaction?.nonce) ssoStoreSet('wts_pkce_nonce', transaction.nonce);
  ssoStoreSet(SSO_TRANSACTION_KEY,JSON.stringify(transaction));
}
function loadSsoTransaction(){
  const savedState = ssoStoreGet('wts_pkce_state');
  const savedVerifier = ssoStoreGet('wts_pkce_verifier');
  const savedNonce = ssoStoreGet('wts_pkce_nonce');
  if(savedVerifier && savedState && savedNonce) {
    return { verifier: savedVerifier, state: savedState, nonce: savedNonce };
  }
  try{const transaction=JSON.parse(ssoStoreGet(SSO_TRANSACTION_KEY) || 'null');if(transaction && transaction.verifier && transaction.state && transaction.nonce && Number(transaction.expires_at)>Date.now())return transaction;}catch{}
  return null;
}
function clearSsoTransaction(){
  ssoStoreRemove('wts_pkce_verifier');
  ssoStoreRemove('wts_pkce_state');
  ssoStoreRemove('wts_pkce_nonce');
  ssoStoreRemove(SSO_TRANSACTION_KEY);
}
function ssoRequested(){try{const query=new URLSearchParams(window.location.search);return query.get('sso')==='1'||query.has('code')||query.has('state')||query.has('error');}catch{return false;}}
function setSsoPending(title='Connecting to Staff Portal…',message='Connecting to your secure school session.'){
  document.documentElement.classList.add('sso-requested');
  const titleNode=$('#ssoPendingTitle');const messageNode=$('#ssoPendingMessage');const returnLink=$('#ssoReturnLink');
  const panel=$('#ssoPendingPanel');if(panel)panel.classList.remove('is-error');
  if(titleNode)titleNode.textContent=title;if(messageNode)messageNode.textContent=message;
  if(returnLink){
    returnLink.hidden=true;
    clearTimeout(window.__wtsSsoPendingTimer);
    window.__wtsSsoPendingTimer=setTimeout(()=>{
      if(document.documentElement.classList.contains('sso-requested')&&returnLink){
        returnLink.href=`${SSO_PORTAL_ORIGIN}/portal`;
        returnLink.textContent='Taking longer than usual? Return to Staff Portal';
        returnLink.hidden=false;
      }
    },4000);
  }
}
const suspendedLoginMessage = 'Your staff access is suspended. Contact school management for assistance.';
function showSsoFailure(error){
  const code=error?.code||error?.message||'SSO_HANDOFF_FAILED';
  const messages={
    SSO_REQUEST_INVALID:'The secure sign-in request was invalid. Return to Staff Portal and open Central Registry again.',
    SSO_CLIENT_OR_REDIRECT_INVALID:'Central Registry is not currently registered with the Staff Portal. Please try again later.',
    SSO_CODE_INVALID:'The secure sign-in response expired. Return to Staff Portal and open Central Registry again.',
    SSO_CODE_EXPIRED:'The secure sign-in response expired. Return to Staff Portal and open Central Registry again.',
    SSO_PKCE_INVALID:'The secure sign-in response could not be verified. Return to Staff Portal and open Central Registry again.',
    SSO_STATE_OR_NONCE_INVALID:'The secure sign-in response could not be verified. Return to Staff Portal and open Central Registry again.',
    REGISTRY_ACCESS_NOT_GRANTED:'This account does not have authorised Central Registry access.',
    CENTRAL_REGISTRY_ACCESS_NOT_GRANTED:'This account does not have authorised Central Registry access.',
    STAFF_SUSPENDED:suspendedLoginMessage,
    REGISTRY_IDENTITY_NOT_ACTIVE:'This staff identity is not active for Central Registry.',
    PORTAL_OPERATING_MODE_RESTRICTED:'Central Registry is temporarily unavailable under the current operating policy.',
    IDENTITY_SERVICE_UNAVAILABLE:'The identity service is temporarily unavailable. Please try again later.'
  };
  setSsoPending('Could not open Central Registry',messages[code]||'The secure Staff Portal handoff did not complete. Return to Staff Portal and open the module again.');
  const panel=$('#ssoPendingPanel');if(panel)panel.classList.add('is-error');
  const returnLink=$('#ssoReturnLink');if(returnLink){returnLink.href=`${SSO_PORTAL_ORIGIN}/portal`;returnLink.textContent='Continue to Staff Portal';returnLink.hidden=false;returnLink.onclick=(event)=>{event.preventDefault();window.history.replaceState({},document.title,window.location.pathname);window.__WTS_CENTRAL_SSO_PENDING=false;beginSso().catch(()=>{window.location.assign(`${SSO_PORTAL_ORIGIN}/portal/sign-in`);});};}
  console.warn('Central Registry SSO handoff failed',code);
}
async function beginSso(){
  if(window.__WTS_CENTRAL_SSO_PENDING)return;
  window.__WTS_CENTRAL_SSO_PENDING=true;
  setSsoPending('Connecting to Staff Portal…','Connecting to your secure school session.');
  const result=await sessionRequest({action:'sso_begin',portal_origin:SSO_PORTAL_ORIGIN});
  if(!result?.authorize_url)throw Object.assign(new Error('SSO_BEGIN_FAILED'),{code:'SSO_BEGIN_FAILED'});
  if(result.transaction?.verifier&&result.transaction?.state&&result.transaction?.nonce){
    saveSsoTransaction(result.transaction);
  }
  window.location.replace(result.authorize_url);
}
async function exchangeSsoCallback(){
  const query=new URLSearchParams(window.location.search);const returnedError=query.get('error') || query.get('code_error');
  if(returnedError)throw Object.assign(new Error(returnedError),{code:returnedError});
  const code=query.get('code');const returnedState=query.get('state');const returnedNonce=query.get('nonce');
  if(!code && !returnedState && !returnedNonce)return null;
  if(!code || !returnedState || !returnedNonce){clearSsoTransaction();throw Object.assign(new Error('SSO_CALLBACK_INVALID'),{code:'SSO_CALLBACK_INVALID'});}
  const transaction=loadSsoTransaction();
  const savedState=ssoStoreGet('wts_pkce_state');
  const savedVerifier=(savedState && savedState === returnedState ? ssoStoreGet('wts_pkce_verifier') : '') || transaction?.verifier || '';
  const result=await sessionRequest({action:'sso_exchange',grant_type:'authorization_code',client_id:SSO_CLIENT_ID,redirect_uri:SSO_REDIRECT_URI,code,code_verifier:savedVerifier,state:returnedState,nonce:returnedNonce});
  clearSsoTransaction();window.history.replaceState({},document.title,`${window.location.pathname}${window.location.hash}`);return result;
}

function canRecoverSso(error){
  const code=error?.code||error?.message||'';
  return ['SSO_REQUEST_INVALID','SSO_PKCE_INVALID','SSO_STATE_OR_NONCE_INVALID','SSO_CALLBACK_INVALID','SSO_CODE_INVALID','SSO_CODE_EXPIRED','CENTRAL_SSO_EXCHANGE_FAILED'].includes(code);
}
function recoverSsoOnce(){
  try{
    const lastAttempt=Number(sessionStorage.getItem(SSO_RECOVERY_KEY)||'0');
    if(lastAttempt && Date.now()-lastAttempt<15000)return false;
    sessionStorage.setItem(SSO_RECOVERY_KEY,String(Date.now()));
    window.history.replaceState({},document.title,window.location.pathname);
    window.__WTS_CENTRAL_SSO_PENDING=false;
    beginSso().catch(showSsoFailure);
    return true;
  }catch{return false;}
}

function showError(error) { const raw=error?.code || error?.message || 'REGISTRY_REQUEST_FAILED'; const friendly={PRIMARY_CLASS_TEACHER_LIMIT:'This Primary class already has two class teachers. Remove one before adding another.',PRIMARY_SUBJECTS_COVERED_BY_CLASS_TEACHER:'Primary classes have no subject teachers — the class teacher(s) cover all subjects automatically.'}; const code=friendly[raw] || raw; toast(code,'error'); if (error?.status===401 && !state.context) lock(); }
function lock() { state.context=null; activeProfile=null; resetCache(); configureNav(); document.body.classList.remove('nav-open'); $('#sidebarToggle')?.setAttribute('aria-expanded','false'); document.body.classList.add('locked'); $('#registryShell').hidden=true; $('#authGate').hidden=false; setSsoPending('Connecting to Staff Portal…','Connecting to your secure school session.'); const returnLink=$('#ssoReturnLink'); if(returnLink){returnLink.href=`${SSO_PORTAL_ORIGIN}/portal/sign-in`;returnLink.textContent='Sign in to Staff Portal';returnLink.hidden=false;} }
function renderHeader({ actor, academicContext }) {
  $('#actorLine').textContent = [actor?.fullName, actor?.designation || 'Staff'].filter(Boolean).join(' · ');
  $('#registryTerm').textContent = academicContext?.session ? `${academicContext.session} · ${academicContext.term || ''}`.trim() : (academicContext?.term || 'Term unavailable');
}

function applyContext(context) { clearTimeout(window.__wtsSsoPendingTimer); document.documentElement.classList.remove('sso-requested'); state.context=context; document.body.classList.remove('locked'); window.portalIntroEnd?.(); $('#authGate').hidden=true; $('#registryShell').hidden=false; renderHeader(context); $('#scopeNotice').textContent=scopeText(); $('#scopeNotice').hidden=false; configureNav(); }
function configureNav() {
  const show=(route,yes)=>{document.querySelectorAll(`[data-route="${route}"]`).forEach((node)=>{node.hidden=!yes;});};
  show('dashboard',true);
  show('students',hasCapability('students.school.read')||hasCapability('students.stage.read')||hasCapability('students.class.read'));
  show('staff',true);
  show('allocations',hasCapability('allocations.school.manage'));
  show('calendar',hasCapability('academic_calendar.manage'));
  const manageRegistrations=hasCapability('portfolio.manage');
  show('registrations',manageRegistrations);
  $('#registrationsPage').hidden=!manageRegistrations;
  closeRegistrationDialog();
  pages.clearRegistrationRows();
  pages.setRegistrationCount(null);
  if(manageRegistrations) void pages.loadRegistrationCount();
}
function defaultRoute(){const visible=[...document.querySelectorAll('.reg-tab[data-route]')].filter((b)=>!b.hidden);return visible[0]?.dataset.route || 'students';}
async function loadRoute(route,force=false) {
  if(route==='dashboard' || (route==='registrations' && !hasCapability('portfolio.manage'))) route=defaultRoute();
  if(state.route==='registrations' && route!=='registrations') { closeRegistrationDialog(); pages.clearRegistrationRows(); }
  state.route=route;
  $$('.registry-page').forEach((page)=>page.classList.toggle('active',page.dataset.page===route));
  $$('[data-route]').forEach((button)=>button.classList.toggle('active',button.dataset.route===route));
  $('#pageTitle').textContent=titles[route] || 'Central Registry';
  if(force) resetCache();
  try {
    if(route==='dashboard') await pages.loadDashboard();
    else if(route==='students') await pages.loadStudents();
    else if(route==='staff') await pages.loadStaff();
    else if(route==='registrations') await pages.loadRegistrations();
    else if(route==='allocations') await pages.loadAllocations();
    else if(route==='calendar') await pages.loadCalendar();
  } catch(error){if(error.status===401) lock();showError(error);}
}
async function loadContext() {
  let context;
  try { context=await getSession(); }
  catch(error) {
    if(hasCapability('portfolio.manage') && (error.status===401 || error.status===403)) lock();
    throw error;
  }
  applyContext(context);
  await loadRoute(state.route || defaultRoute(),true);
}
async function write(action,payload={}) { try { if(action.startsWith('registration.') && !hasCapability('portfolio.manage')) throw new Error('REGISTRY_CAPABILITY_DENIED'); const result=await registryRequest('write',action,{...payload,requestId:payload.requestId || requestId()}); toast(result.code || 'Saved','success'); resetCache(); await loadContext(); return result; } catch(error){ if(error.status===401) lock(); showError(error); throw error; } }
async function preparePhoto(file){if(!file||!/^image\/(png|jpeg|webp)$/i.test(file.type)||file.size>8*1024*1024)throw Object.assign(new Error('PHOTO_IMAGE_INVALID'),{code:'PHOTO_IMAGE_INVALID'});const source=await createImageBitmap(file);const size=360;const canvas=document.createElement('canvas');canvas.width=size;canvas.height=size;const context=canvas.getContext('2d');context.fillStyle='#eef3f8';context.fillRect(0,0,size,size);const scale=Math.min(size/source.width,size/source.height);const width=Math.round(source.width*scale);const height=Math.round(source.height*scale);context.drawImage(source,(size-width)/2,(size-height)/2,width,height);source.close?.();const dataUrl=canvas.toDataURL('image/jpeg',.76);if(dataUrl.length>430000)throw Object.assign(new Error('PHOTO_IMAGE_TOO_LARGE'),{code:'PHOTO_IMAGE_TOO_LARGE'});return dataUrl;}
function lagosToday(){
  return new Intl.DateTimeFormat('sv-SE',{timeZone:'Africa/Lagos'}).format(new Date());
}
function pupilAge(dob,manual){
  if(!dob)return manual ?? '';
  const today=lagosToday();
  if(dob>today)return '';
  return String(Number(today.slice(0,4))-Number(dob.slice(0,4))-Number(today.slice(5)<dob.slice(5)));
}
function pupilBirthDate(dob){
  if(!dob)return 'Not recorded';
  return new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',year:'numeric',timeZone:'UTC'}).format(new Date(dob+'T00:00:00Z'));
}
function openStudentDialog(student={},mode='edit') {
  const dialog=$('#recordDialog');const isRestore=mode==='restore';
  $('#dialogTitle').textContent=student.id?(isRestore?'Restore pupil / student':'Update pupil / student'):'Admit pupil / student';$('#dialogError').textContent='';
  $('#dialogBody').innerHTML=`<div class="photo-field"><img id="dialogPhotoPreview" class="photo-preview" src="${esc(student.photo || '/public-school-logo.webp')}" alt="Pupil or student picture"><input id="dialogPhotoData" type="hidden"><div class="photo-actions"><label>Choose picture<input id="dialogPhotoFile" type="file" accept="image/png,image/jpeg,image/webp" ${isRestore?'disabled':''}></label></div><div class="photo-note">The image is resized automatically before secure upload.</div></div><label class="full">Full name<input name="name" maxlength="160" required value="${esc(student.name || '')}" ${isRestore?'readonly':''}></label><label>Gender<select name="gender" ${isRestore?'disabled':''}><option value="">Select</option><option value="male" ${String(student.gender).toLowerCase()==='male'?'selected':''}>Male</option><option value="female" ${String(student.gender).toLowerCase()==='female'?'selected':''}>Female</option></select></label><label>Class<select name="classKey" id="dialogClass" required></select></label><label>Admission date<input name="admissionDate" type="date" max="${new Date().toISOString().slice(0,10)}" value="${esc(student.admission_date || '')}" ${isRestore?'disabled':''}></label><label>House<input name="house" maxlength="80" value="${esc(student.house || '')}" ${isRestore?'disabled':''}></label><label>Date of birth (optional)<input name="dateOfBirth" type="date" max="${lagosToday()}" value="${esc(student.date_of_birth || '')}" ${isRestore?'disabled':''}></label><label>Age<input name="age" maxlength="20" value="${esc(student.age || '')}" ${isRestore?'disabled':''}></label><div class="full panel-divider"><strong>Guardian data (actual school data only)</strong><small class="muted">Leave blank when no verified guardian information is available.</small></div><label>Guardian full name<input name="guardianFullName" maxlength="160" value="${esc(student.guardian?.fullName || '')}" ${isRestore?'disabled':''}></label><label>Relationship<input name="guardianRelationship" maxlength="80" placeholder="Parent / Guardian" value="${esc(student.guardian?.relationship || '')}" ${isRestore?'disabled':''}></label><label>Guardian phone<input name="guardianPhone" maxlength="40" value="${esc(student.guardian?.primaryPhone || '')}" ${isRestore?'disabled':''}></label><label>Guardian WhatsApp<input name="guardianWhatsappNumber" maxlength="40" value="${esc(student.guardian?.whatsappPhone || '')}" ${isRestore?'disabled':''}></label><label>Guardian email<input name="guardianEmail" type="email" maxlength="254" value="${esc(student.guardian?.email || '')}" ${isRestore?'disabled':''}></label><label class="check-row"><input name="guardianNotificationConsent" type="checkbox" ${student.guardian?.notificationConsent?'checked':''} ${isRestore?'disabled':''}> Notification consent</label>`;
  const dob=$('#dialogBody [name="dateOfBirth"]');
  const age=$('#dialogBody [name="age"]');
  let manual=age.value;
  function syncAge(){
    age.disabled=isRestore || Boolean(dob.value);
    age.value=pupilAge(dob.value,manual);
  }
  age.addEventListener('input',()=>{manual=age.value;});
  dob.addEventListener('input',syncAge);
  dob.addEventListener('change',syncAge);
  syncAge();
  const select=$('#dialogClass');pagesLoadClasses(select,student.class_key);
  $('#dialogPhotoFile')?.addEventListener('change',async(event)=>{try{const photo=await preparePhoto(event.target.files?.[0]);$('#dialogPhotoData').value=photo;$('#dialogPhotoPreview').src=photo;}catch(error){$('#dialogError').textContent=error.code||error.message;}});
  $('#recordForm').onsubmit=async(event)=>{if(event.submitter?.value === 'cancel') { dialog.close(); return; } event.preventDefault();const values=Object.fromEntries(new FormData(event.currentTarget).entries());if(student.id){
    if(values.dateOfBirth===(student.date_of_birth || ''))delete values.dateOfBirth;
    if(values.age===(student.age ?? ''))delete values.age;
    if(values.house===(student.house ?? ''))delete values.house;
  }
  if(dob.value)delete values.age;
  try{const result=await write(student.id?(isRestore?'students.restore':'students.update'):'students.create',student.id?(isRestore?{studentId:student.id,classKey:values.classKey}:{studentId:student.id,...values}):values);const studentId=result.studentId || student.id;const photo=$('#dialogPhotoData')?.value;if(photo&&studentId)await uploadPhoto('student',studentId,photo,requestId());if(event.submitter?.value === 'cancel') { dialog.close(); return; }
  if(values.guardianFullName && studentId)await write('guardian.upsert',{studentId,fullName:values.guardianFullName,relationship:values.guardianRelationship || 'Guardian',phone:values.guardianPhone,whatsappNumber:values.guardianWhatsappNumber,email:values.guardianEmail,isPrimary:true,isLegalGuardian:true,notificationConsent:values.guardianNotificationConsent==='on',preferredLanguage:'english'});resetCache();dialog.close();await loadContext();}catch(error){$('#dialogError').textContent=error.code || error.message;}};dialog.showModal();
}
function openStudentArchiveDialog(student) {
  const dialog=$('#recordDialog');$('#dialogTitle').textContent='Archive pupil / student';$('#dialogError').textContent='';
  $('#dialogBody').innerHTML=`<p class="full muted">${esc(student.name || 'Pupil / student')} · ${esc(student.admno || studentClassLabel(student.class_key,student.class_label) || '')}</p><label>Lifecycle status<select name="lifecycleStatus" required><option value="archived">Archived</option><option value="graduated">Graduated</option><option value="transferred">Transferred</option><option value="withdrawn">Withdrawn</option><option value="suspended">Suspended</option></select></label>`;
  $('#recordForm').onsubmit=async(event)=>{if(event.submitter?.value === 'cancel') { dialog.close(); return; } event.preventDefault();const values=Object.fromEntries(new FormData(event.currentTarget).entries());try{await write('students.archive',{studentId:student.id,lifecycleStatus:values.lifecycleStatus});dialog.close();}catch(error){$('#dialogError').textContent=error.code || error.message;}};dialog.showModal();
}
async function pagesLoadClasses(select,value){try{const data=await registryRequest('read','catalog',{});(data.classes||[]).filter((item)=>item.is_active && !item.class_key.includes('::')).forEach((item)=>select.append(new Option(studentClassLabel(item.class_key,item.display_name),item.class_key)));select.value=value || ''; }catch(error){showError(error);}}
async function handleStudentAction(event){const button=event.target.closest('[data-student-action]');if(!button)return;const id=button.dataset.studentId;if(button.dataset.studentAction==='profile'){await openProfileDialog('student',id);return;}const data=await registryRequest('read','student',{studentId:id});const student=data.students?.[0];if(!student)return;if(button.dataset.studentAction==='archive'){openStudentArchiveDialog(student);return;}const guardianData=await registryRequest('read','guardians',{studentId:id}).catch(()=>({guardians:[]}));const guardian=(guardianData.guardians||[]).find((item)=>item.isPrimary) || guardianData.guardians?.[0];openStudentDialog({...student,guardian},button.dataset.studentAction==='restore'?'restore':'edit');}
async function handleStaffAction(event){const button=event.target.closest('[data-staff-action="profile"]');if(!button)return;await openProfileDialog('staff',button.dataset.staffId);}

function profileDepartment(classKey, value){const match=String(classKey||'').match(/^ss[23](?:-(arts|science|business|general))?$/);return value || (match && match[1] !== 'general' ? match[1] : '');}
function profilePortfolioName(item){return item.name || item.portfolio_name || item.portfolioCode || 'Custom portfolio';}
const staffAccessTemplates=[
  ['','Profile only','Visible designation only; no additional pupil / student scope'],
  ['principal','Principal','All pupils and students and management Registry controls'],
  ['director','Director','All pupils and students and management Registry controls'],
  ['vice_principal','Vice Principal','All pupils and students and management Registry controls'],
  ['director_primary','Director of Primary School Affairs','Early-childhood and Primary pupils'],
  ['headmistress','Headmistress','Early-childhood through Primary 1 pupils'],
  ['assistant_headmistress','Assistant Headmistress','Early-childhood through Primary 1 pupils'],
  ['class_teacher','Class Teacher','Assigned class pupils and students'],
  ['subject_teacher','Subject Teacher','Assigned subject context'],
  ['bursar','Bursar','Profile-only designation']
];
function accessTemplateOptions(selected=''){return staffAccessTemplates.map(([code,label])=>`<option value="${esc(code)}" ${code===selected?'selected':''}>${esc(label)}</option>`).join('');}
function accessTemplateLabel(code){return staffAccessTemplates.find(([value])=>value===code)?.[1] || 'Profile only';}
function profileRow(text, detail, actions=[]){const node=document.createElement('div');node.className='stack-row';const main=document.createElement('div');const strong=document.createElement('strong');strong.textContent=text;const small=document.createElement('small');small.textContent=detail || '';main.append(strong,small);node.append(main);if(actions.length){const buttons=document.createElement('div');buttons.className='row-actions';actions.forEach((button)=>buttons.append(button));node.append(buttons);}return node;}
function staffDuties(duties) {
  return duties?.length ? `<ul>${duties.map(duty=>`<li>${esc(duty)}</li>`).join('')}</ul>` : '<p>No duties recorded.</p>';
}

async function loadStaffControl(owner, notice = '') {
  const box = $('#staffControl');
  const personId = owner.profile.central_person_id;
  const current = () => activeProfile === owner && $('#staffControl') === box;
  if (!personId) {
    box.textContent = 'Staff access unavailable. This profile has no linked person.';
    return;
  }
  box.textContent = 'Loading staff access…';
  let data;
  try {
    data = await profileRequest({action:'staff.read', personId});
  } catch (error) {
    if (!current()) return;
    if (error.status === 403) { box.hidden = true; return; }
    box.innerHTML = `${esc(notice)} Staff access unavailable. <button type="button" class="ghost">Retry</button>`;
    $('button', box).onclick = () => loadStaffControl(owner, notice);
    return;
  }
  if (!current()) return;
  if (!data.allowed) { box.hidden = true; return; }
  const {suspended, version, history = []} = data;
  const action = suspended ? 'reactivate' : 'suspend';
  const label = suspended ? 'Reactivate' : 'Suspend';
  const canChange = data.canChange && typeof suspended === 'boolean' && version;
  box.innerHTML = `<p class="panelEyebrow">MANAGEMENT ONLY</p>
    <h3>Staff access · ${suspended ? 'Suspended' : 'Active'}</h3>
    <p role="status">${esc(notice)}</p>
    ${canChange ? `<button type="button" class="ghost" id="staffChange">${label} account</button>` : '<p>Access cannot be changed for this profile.</p>'}
    <div id="staffConfirmation"></div>
    <h4>Suspension history</h4>
    ${history.map(item => `<div class="stack-row"><div><strong>${esc(item.action)}</strong>
      <small>${esc(item.actor)} · ${esc(new Date(item.at).toLocaleString())}</small>
      <p>${esc(item.reason)}</p><details><summary>Duties at the time</summary>${staffDuties(item.duties)}</details></div></div>`).join('') || '<p>No changes recorded.</p>'}`;
  if (!canChange) return;
  const start = $('#staffChange', box);
  const confirmation = $('#staffConfirmation', box);
  start.onclick = () => {
    start.hidden = true;
    confirmation.innerHTML = `<form class="form-grid">
      <div class="full"><h4>${label} ${esc(owner.profile.full_name)}?</h4>
      <p>${suspended ? 'Sign-in will resume. Duties and score-entry grants must be reassigned separately.' : 'This ends existing sessions, blocks sign-in and removes score-entry grants. The duties below will become unassigned.'}</p>
      ${staffDuties(data.duties)}</div>
      ${suspended ? '' : '<label class="full">Reason (required)<textarea name="reason" rows="3" required></textarea></label>'}
      <p class="full" role="alert"></p>
      <button type="button" class="ghost">Cancel</button><button type="submit" class="primary">Confirm ${suspended ? 'reactivation' : 'suspension'}</button></form>`;
    const form = $('form', confirmation);
    const input = form.elements.reason;
    input?.focus();
    $('button[type="button"]', form).onclick = () => {
      confirmation.replaceChildren();
      start.hidden = false;
      start.focus();
    };
    form.onsubmit = async event => {
      event.preventDefault();
      if (!current() || form.querySelector('[type=submit]').disabled) return;
      const reason = input?.value.trim() || '';
      const alert = $('[role="alert"]', form);
      if (!suspended && !reason) { alert.textContent = 'Enter a reason.'; input.focus(); return; }
      for (const element of form.elements) element.disabled = true;
      let message;
      try {
        await profileRequest({action:`staff.${action}`, personId, version, reason});
        message = suspended ? 'Staff member reactivated.' : 'Staff member suspended.';
      } catch (error) {
        if (error.status === 409) {
          message = 'This record changed. Review the latest status and duties before confirming again.';
        } else if (error.status === 400) {
          if (!current()) return;
          for (const element of form.elements) element.disabled = false;
          alert.textContent = `Change declined (${error.code}). Check the reason and try again.`;
          return;
        } else {
          message = 'Could not confirm the change. Check the latest status before trying again.';
        }
      }
      resetCache();
      if (state.route === 'staff' && state.context) pages.loadStaff().catch(showError);
      if (current()) await loadStaffControl(owner, message);
    };
  };
}

function renderProfileDialog(){
  const target=$('#profileDialogBody');const profile=activeProfile?.profile || {};const type=activeProfile?.targetType;const canManage=hasCapability('portfolio.manage');const senior=type==='student' && /^ss[123](?:-(arts|science|business|general))?$/.test(String(profile.class_key||''));const departmentEligible=type==='student' && /^ss[23](?:-(arts|science|business|general))?$/.test(String(profile.class_key||''));
  if(!target)return;
  const title=[type==='staff'?profile.title:null, profile.full_name || profile.name].filter(Boolean).join(' ') || 'Profile';$('#profileDialogTitle').textContent=title;$('#profileDialogIntro').textContent=type==='student'?`${profile.admno || 'Pupil / student'} · ${studentClassLabel(profile.class_key,profile.class_label || '')}`:`${profile.staff_number || 'Staff record'} · ${profile.designation || 'Staff profile'}`;
  let html=`<div class="profile-summary-grid"><div><span>Full name</span><strong>${esc([type==='staff'?profile.title:null, profile.full_name || profile.name].filter(Boolean).join(' ') || '—')}</strong></div>${type==='staff'&&profile.title?`<div><span>Title</span><strong>${esc(profile.title)}</strong></div>`:''}<div><span>${type==='student'?'Class':'Staff number'}</span><strong>${esc(type==='student'?(studentClassLabel(profile.class_key,profile.class_label || '—')):(profile.staff_number || '—'))}</strong></div>${type==='student'?`<div><span>Permanent number</span><strong>${esc(profileRecordedValue(profile,'admno'))}</strong></div><div><span>Date of birth</span><strong>${esc(pupilBirthDate(profile.date_of_birth))}</strong></div><div><span>Age</span><strong>${esc(pupilAge(profile.date_of_birth,profile.age) || 'Not recorded')}</strong></div><div><span>Gender</span><strong>${esc(profileRecordedValue(profile,'gender'))}</strong></div>`:`<div><span>Employment</span><strong>${esc(profile.employment_status || 'Active')}</strong></div>`}</div>`;
  if(type==='student')html+='<p class="muted small">Not recorded means the returned field is empty. Unavailable means the profile service did not return that field; it does not confirm missing school data.</p>';
  if(type==='student')html+=`<section class="profile-section"><div class="section-head"><div><p class="panelEyebrow">CONTACT</p><h3>Parents / guardians</h3><p class="muted small">Numbers come from the guardian record. Update them from the Pupils & Students list.</p></div></div><div id="profileGuardianList"><div class="empty">Loading guardian details…</div></div></section>`;
  if(departmentEligible)html+=`<section class="profile-section"><div class="section-head"><div><p class="panelEyebrow">ACADEMIC STREAM</p><h3>Department</h3><p class="muted small">Select the senior-secondary department for this student.</p></div></div><form id="profileDepartmentForm" class="inline-form"><label>Department<select id="profileDepartment" required><option value="">Select department</option><option value="arts">Arts</option><option value="science">Science</option><option value="business">Business</option></select></label><button class="primary" type="submit">Save department</button></form></section>`;
  if(canManage && type==='staff')html+='<section class="profile-section" id="staffControl" aria-live="polite"></section>';
  if(canManage && type==='staff')html+=`<section class="profile-section"><div class="section-head"><div><p class="panelEyebrow">MANAGEMENT ONLY</p><h3>Custom portfolios</h3><p class="muted small">Create a school portfolio attached to this profile. A visible name never grants access by itself; choose an approved access template when a staff member needs a defined school scope.</p></div></div><div id="profilePortfolioList" class="profile-portfolio-list"></div><form id="profileCustomPortfolioForm" class="form-grid profile-custom-form"><label>Portfolio name<input id="profileCustomPortfolioName" maxlength="120" required placeholder="e.g. Examination Coordinator"></label><label class="full">Description<textarea id="profileCustomPortfolioDescription" maxlength="500" rows="3" placeholder="Optional management description"></textarea></label>${type==='staff'?`<label class="full">Access template<select id="profileCustomPortfolioTemplate">${accessTemplateOptions()}</select><small class="muted">Templates are limited to approved school roles; technical authority is never assignable here.</small></label>`:''}<button class="primary" type="submit">Create custom portfolio</button></form></section>`;
  

    
    if(type === 'staff' && hasCapability('allocations.school.manage')) {
      html += '<section class="profile-section"><div class="section-head"><div><p class="panelEyebrow">DUTIES</p><h3>Assign class & subjects</h3></div></div><form id="profileClassAllocationForm" class="form-grid profile-custom-form"><label>Class<select id="profileAllocationClass" required></select></label><label>Responsibility<select id="profileAllocationResponsibility"><option value="class_teacher">Class teacher</option><option value="assistant_class_teacher">Second class teacher / assistant</option></select></label><button class="primary" type="submit">Assign class responsibility</button><p class="muted small full">Primary (Creche–Primary 5): up to two class teachers cover all subjects — no separate subject allocation needed.</p></form><form id="profileSubjectAllocationForm" class="form-grid profile-custom-form"><label>Class<select id="profileSubjectClass" required></select></label><fieldset class="full" id="profileSubjectChoicesFieldset" hidden><legend>Subjects</legend><div id="profileSubjectChoices" class="check-grid"></div></fieldset><p class="muted small full" id="profileSubjectFormNote" hidden>Primary classes (Creche–Primary 5) have no subject teachers — the class teacher(s) cover all subjects automatically.</p><button class="primary" type="submit" id="profileSubjectSubmit">Assign subject responsibilities</button></form></section>';
    }
    
    target.innerHTML=html;

  if(type==='staff' && canManage)loadStaffControl(activeProfile);
  if(type==='student' && activeProfile && activeProfile.targetId)loadProfileGuardians(activeProfile.targetId);

  if(departmentEligible){$('#profileDepartment').value=profileDepartment(profile.class_key,profile.department_code);$('#profileDepartmentForm').onsubmit=async(event)=>{event.preventDefault();const targetId=activeProfile.targetId;try{await profileRequest({action:'department.update',targetType:'student',targetId,departmentCode:$('#profileDepartment').value,requestId:requestId()});toast('Department updated','success');resetCache();await openProfileDialog('student',targetId);}catch(error){showError(error);}};}
  
    const list=$('#profilePortfolioList');
    
    if(type === 'staff' && hasCapability('allocations.school.manage')) {
      const currentTargetId = activeProfile.targetId;
      registryRequest('read','catalog',{}).then(catalog => {
        const classes = (catalog.classes || []).filter(c => !c.class_key.includes('::'));
        const classSelect = document.getElementById('profileAllocationClass');
        const subjectClass = document.getElementById('profileSubjectClass');
        if(classSelect && subjectClass) {
          classSelect.innerHTML = '<option value="">Choose class</option>';
          subjectClass.innerHTML = '<option value="">Choose class</option>';
          classes.filter(c => c.is_active !== false).forEach(c => {
             classSelect.add(new Option(studentClassLabel(c.class_key, c.display_name), c.class_key));
             subjectClass.add(new Option(studentClassLabel(c.class_key, c.display_name), c.class_key));
          });
          
          subjectClass.addEventListener('change', () => {
             const subjects = catalog.subjects || [];
             const val = subjectClass.value;
             const isSec = classes.find(c => c.class_key === val)?.stage_code === 'secondary';
             const fieldset = document.getElementById('profileSubjectChoicesFieldset');
             const node = document.getElementById('profileSubjectChoices');
             const note = document.getElementById('profileSubjectFormNote');
             const submit = document.getElementById('profileSubjectSubmit');
             if(fieldset) fieldset.hidden = !val || !isSec;
             if(note) note.hidden = !(val && !isSec);
             if(submit) submit.hidden = !(val && isSec);
             if(node) {
               node.innerHTML = '';
               if(val && isSec) {
                 subjects.filter(s => s.class_key === val).forEach(s => {
                   const lbl = document.createElement('label');
                   const inp = document.createElement('input');
                   inp.type = 'checkbox';
                   inp.value = s.subject_index;
                   lbl.append(inp, document.createTextNode(s.subject_name));
                   node.append(lbl);
                 });
               }
             }
          });
        }
      }).catch(console.error);

      document.getElementById('profileClassAllocationForm')?.addEventListener('submit', async(event) => {
        event.preventDefault();
        try {
          await write('allocations.class.set', { classKey: document.getElementById('profileAllocationClass').value, staffId: currentTargetId, responsibility: document.getElementById('profileAllocationResponsibility').value, reason: 'Assigned via Profile' });
          document.getElementById('profileAllocationClass').value = '';
        } catch(e) { /* Error shown by write() */ }
      });
      document.getElementById('profileSubjectAllocationForm')?.addEventListener('submit', async(event) => {
        event.preventDefault();
        try {
          const subjectIndexes = Array.from(document.querySelectorAll('#profileSubjectChoices input:checked')).map(i => Number(i.value));
          await write('allocations.subject.set', { classKey: document.getElementById('profileSubjectClass').value, staffId: currentTargetId, subjectIndexes, reason: 'Assigned via Profile' });
          document.getElementById('profileSubjectClass').value = '';
          document.getElementById('profileSubjectChoicesFieldset').hidden = true;
          document.getElementById('profileSubjectFormNote').hidden = true;
          document.getElementById('profileSubjectSubmit').hidden = false;
        } catch(e) { /* Error shown by write() */ }
      });
    }
if(list){const assignments=activeProfile.portfolios||[];if(!assignments.length){list.innerHTML='<div class="empty profile-info-note">No portfolio has been created for this profile.</div>';}else assignments.forEach((item)=>{const custom=item.custom===true || item.metadata?.custom===true;const active=item.assignment_status==='active';const actions=[];if(custom&&active&&type==='staff'){const templateWrap=document.createElement('label');templateWrap.className='profile-template-control';templateWrap.textContent='Access';const template=document.createElement('select');template.innerHTML=accessTemplateOptions(item.access_template_code || '');templateWrap.append(template);const apply=document.createElement('button');apply.type='button';apply.className='ghost';apply.textContent='Apply';apply.onclick=async()=>{try{await profileRequest({action:'portfolio.access_template',targetType:'staff',targetId:activeProfile.targetId,assignmentId:item.assignment_id,accessTemplateCode:template.value,requestId:requestId()});toast('Access template updated','success');resetCache();await openProfileDialog('staff',activeProfile.targetId);}catch(error){showError(error);}};const templateActions=document.createElement('div');templateActions.className='profile-template-actions';templateActions.append(templateWrap,apply);actions.push(templateActions);}if(custom&&active){const remove=document.createElement('button');remove.type='button';remove.className='ghost danger';remove.textContent='Remove';remove.onclick=async()=>{const targetId=activeProfile.targetId;try{await profileRequest({action:'portfolio.end',targetType:type,targetId,assignmentId:item.assignment_id,requestId:requestId()});toast('Portfolio removed','success');resetCache();await openProfileDialog(type,targetId);}catch(error){showError(error);}};actions.push(remove);}const templateDetail=item.access_template_code ? ` · access ${accessTemplateLabel(item.access_template_code)}` : '';list.appendChild(profileRow(`${profilePortfolioName(item)}${custom?' · Custom':''}`,`${item.description || `${item.assignment_status || 'active'} · ${item.academic_session || 'current'}`}${templateDetail}`,actions));});}
  $('#profileCustomPortfolioForm')?.addEventListener('submit',async(event)=>{event.preventDefault();const targetId=activeProfile.targetId;const name=$('#profileCustomPortfolioName').value.trim();const description=$('#profileCustomPortfolioDescription').value.trim();const template=$('#profileCustomPortfolioTemplate')?.value || '';try{const result=await profileRequest({action:'portfolio.create',targetType:type,targetId,portfolioName:name,portfolioDescription:description,requestId:requestId()});if(type==='staff'&&result.assignmentId){await profileRequest({action:'portfolio.access_template',targetType:'staff',targetId,assignmentId:result.assignmentId,accessTemplateCode:template,requestId:requestId()});}toast('Custom portfolio created','success');resetCache();await openProfileDialog(type,targetId);}catch(error){showError(error);}});
}
async function loadProfileGuardians(studentId){
  const box=$('#profileGuardianList');
  const owner=activeProfile;
  const requestVersion=profileRequestVersion;
  const stale=()=>activeProfile!==owner || requestVersion!==profileRequestVersion || owner?.targetType!=='student' || owner.targetId!==studentId || $('#profileGuardianList')!==box;
  if(!box || stale())return;
  try{
    const data=await registryRequest('read','guardians',{studentId});
    if(stale())return;
    if(!Array.isArray(data.guardians))throw new Error('Guardian response unavailable');
    const rows=data.guardians;
    if(!rows.length){box.innerHTML='<div class="empty profile-info-note">No parent or guardian record has been recorded for this pupil / student.</div>';return;}
    box.innerHTML=rows.map((g)=>{
      const meta=[profileRecordedValue(g,'relationship')];
      if(g.isPrimary===true)meta.push('primary');
      if(g.notificationConsent===true)meta.push('WhatsApp consent');
      if(g.status && g.status!=='active')meta.push(`status: ${g.status}`);
      const contacts=`<span class="badge">Phone: ${esc(profileRecordedValue(g,'primaryPhone'))}</span><span class="badge">WhatsApp: ${esc(profileRecordedValue(g,'whatsappPhone'))}</span><span class="badge">Email: ${esc(profileRecordedValue(g,'email'))}</span>`;
      return `<div class="stack-row"><div><strong>${esc(profileRecordedValue(g,'fullName'))}</strong><small>${esc(meta.join(' · '))}</small></div><div class="row-actions">${contacts}</div></div>`;
    }).join('');
  }catch(error){
    if(stale())return;
    box.innerHTML='<div class="empty">Guardian details unavailable ('+esc(error && error.code || 'ERROR')+').</div>';
  }
}
async function openProfileDialog(targetType,targetId){
  const requestVersion=++profileRequestVersion;
  // Invalidate the prior student's guardian read as soon as intent changes.
  activeProfile=null;
  const dialog=$('#profileDialog');
  $('#profileDialogTitle').textContent='Loading profile…';$('#profileDialogIntro').textContent='';$('#profileDialogBody').textContent='Loading recorded details…';
  $('#profileDialogBody').setAttribute('aria-busy','true');
  if(dialog&&!dialog.open)dialog.showModal();
  let result;
  try{result=await profileRequest({action:'read',targetType,targetId});}
  catch(error){
    if(requestVersion!==profileRequestVersion)return;
    $('#profileDialogTitle').textContent='Profile could not be loaded';
    $('#profileDialogIntro').textContent='Please retry to load the recorded details.';
    const body=$('#profileDialogBody');
    body.setAttribute('aria-busy','false');
    body.textContent='Profile details are unavailable. Try again.';
    const retry=document.createElement('button');
    retry.type='button';retry.className='ghost';retry.textContent='Retry';
    retry.onclick=()=>{if(requestVersion!==profileRequestVersion)return;openProfileDialog(targetType,targetId).catch(showError);};
    body.append(retry);
    return;
  }
  if(requestVersion!==profileRequestVersion)return;
  $('#profileDialogBody').setAttribute('aria-busy','false');
  activeProfile={targetType,targetId,profile:result.profile || {},portfolios:result.portfolios || []};
  renderProfileDialog();
  if(dialog&&!dialog.open)dialog.showModal();
}
async function handleSignature(file){if(!file)return;const reader=new FileReader();reader.onload=async()=>{try{await uploadSignature(reader.result,requestId());toast('Signature uploaded','success');resetCache();await loadContext();}catch(error){showError(error);}};reader.readAsDataURL(file);}
async function handleSelfPhoto(file){if(!file)return;try{const photo=await preparePhoto(file);$('#selfPhotoPreview').src=photo;await uploadPhoto('staff',state.context?.actor?.staffId||null,photo,requestId());toast('Profile picture updated','success');resetCache();await loadContext();}catch(error){showError(error);}}
const registrationReviewCopy={
  'registration.approve': ['Approve staff registration', 'Approve', 'Registration approved.'],
  'registration.reject': ['Reject staff registration', 'Reject', 'Registration rejected.'],
  'registration.under_review': ['Mark registration under review', 'Mark under review', 'Registration marked under review.'],
  'registration.reconsider': ['Reconsider rejected registration', 'Return to pending', 'Registration returned to pending.'],
};
let registrationReview=null;

function closeRegistrationDialog() {
  registrationReview=null;
  const dialog=$('#registrationDialog');
  if(dialog.open) dialog.close();
  $('#registrationForm').onsubmit=null;
  $('#registrationDialogIntro').textContent='';
  $('#registrationDialogBody').replaceChildren();
  $('#registrationDialogError').textContent='';
}

function reviewRegistration(registration,action) {
  if(state.route!=='registrations' || registrationReview || !pages.canReviewRegistration(registration,action)) return;
  const dialog=$('#registrationDialog');
  const form=$('#registrationForm');
  const body=$('#registrationDialogBody');
  const alert=$('#registrationDialogError');
  const submit=$('#registrationDialogSubmit');
  const cancel=$('#registrationDialogCancel');
  const [title,label,success]=registrationReviewCopy[action] || [];
  if(!title) return;
  const context=state.context;
  const owner=registrationReview={busy:false};
  const current=()=>registrationReview===owner && context===state.context && state.route==='registrations' && pages.canReviewRegistration(registration,action);
  const approval=action==='registration.approve';
  const rejection=action==='registration.reject';
  $('#registrationDialogTitle').textContent=title;
  $('#registrationDialogIntro').textContent=`${[registration.title, registration.full_name].filter(Boolean).join(' ') || 'Staff registration'} · ${registration.email || 'No email'}`;
  submit.textContent=label;
  submit.disabled=cancel.disabled=false;
  alert.textContent='';
  if(approval) {
    body.innerHTML=`<label>Staff category<select name="staffCategory" required><option value="">Select category</option><option value="teaching">Teaching</option><option value="non_teaching">Non-teaching</option><option value="management">Management</option><option value="contract">Contract</option><option value="casual">Casual</option></select></label>
      <label>Designation<input name="designation" maxlength="160" required></label>
      <label>Department<input name="department" maxlength="160" required></label>
      <label>School section<input name="schoolSection" maxlength="160" required></label>
      <label class="full">Duties<textarea name="duties" maxlength="500" rows="3" required></textarea><small class="muted">Assign classes and subjects separately after approval. The applicant signs in with their original registration password.</small></label>`;
  } else if(rejection) {
    body.innerHTML='<label class="full">Rejection reason<textarea name="reason" minlength="8" maxlength="500" rows="3" required></textarea></label>';
  } else {
    body.innerHTML=action==='registration.reconsider'
      ? '<p class="full">This returns the application to Pending. Access stays blocked until approval. The applicant will then sign in with their original registration password.</p>'
      : '<p class="full">This moves the application from Pending to Under review.</p>';
  }
  // Reuse the same request ID when retrying an unchanged submission after a network error.
  let lastValues, reviewRequestId;
  form.onsubmit=async(event)=>{
    event.preventDefault();
    if(!current() || owner.busy) return;
    const values=Object.fromEntries([...new FormData(form)].map(([key,value])=>[key,value.trim()]));
    const missing=approval && ['staffCategory','designation','department','schoolSection','duties'].find(key=>!values[key]);
    if(missing) {
      alert.textContent='Complete all five fields before approving.';
      form.elements[missing].focus();
      return;
    }
    if(rejection && values.reason.length<8) {
      alert.textContent='Enter a rejection reason of at least 8 characters.';
      form.elements.reason.focus();
      return;
    }
    const signature=JSON.stringify(values);
    if(signature!==lastValues) { lastValues=signature; reviewRequestId=requestId(); }
    owner.busy=true;
    for(const element of form.elements) element.disabled=true;
    alert.textContent='';
    let result;
    try { result=await registryRequest('write',action,{registrationId:registration.id,...values,requestId:reviewRequestId}); }
    catch(error) {
      if(!current()) return;
      if(error.status===401 || error.status===403) {
        closeRegistrationDialog();
        pages.clearRegistrationRows();
        pages.setRegistrationCount(null);
        await loadContext().catch(showError);
        return;
      }
      owner.busy=false;
      for(const element of form.elements) element.disabled=false;
      alert.textContent=error.code || 'Could not save this decision. Try again.';
      return;
    }
    if(context!==state.context || !hasCapability('portfolio.manage')) return;
    resetCache();
    toast(result.code==='STAFF_REGISTRATION_ALREADY_APPROVED' ? 'This registration was already approved.' : success,'success');
    if(registrationReview===owner) closeRegistrationDialog();
    if(state.route==='registrations') $('#registrationStatus').focus();
    void pages.loadRegistrationCount();
    if(state.route==='registrations') await pages.loadRegistrations().catch(showError);
  };
  dialog.showModal();
}
function endAllocation(item,type){
  const dialog=$('#allocationEndDialog');const form=$('#allocationEndForm');const error=$('#allocationEndError');
  if(!dialog||!form)return;
  pendingAllocationEnd={item,type}; error.textContent=''; $('#allocationEndIntro').textContent=`${item.class_name || item.class_key || 'Allocation'} · ${item.subject_name || item.responsibility?.replace(/_/g, ' ') || item.full_name || ''}`; if(document.getElementById('allocationEndReason')) $('#allocationEndReason').value='Allocation ended through Central Registry';
  form.onsubmit=async(event)=>{if(event.submitter?.value === 'cancel') { dialog.close(); return; } event.preventDefault(); const reason = $('#allocationEndReason')?.value?.trim() || 'Allocation ended through Central Registry'; try{await write(type,{allocationId:pendingAllocationEnd.item.id,reason});pendingAllocationEnd=null;dialog.close();}catch(result){error.textContent=result.code || result.message;}};dialog.showModal();
}

$('#loginForm')?.addEventListener('submit',async(event)=>{event.preventDefault();$('#authError').textContent='';try{const result=await sessionRequest({action:'login',login:$('#loginName')?.value?.trim() || '',password:$('#loginPassword')?.value || ''});if(result.must_change_password){$('#authError').textContent='Password change is required. Use Forgot or set password before entering Registry.';return;}applyContext(result.context || await getSession());await loadRoute(defaultRoute(),true);}catch(error){$('#authError').textContent=error.code==='STAFF_SUSPENDED' ? suspendedLoginMessage : error.code || error.message;}});
$('#headerSignOut').addEventListener('click',async()=>{try{await sessionRequest({action:'logout'});}catch{/* cookie is cleared locally */}lock();window.location.assign(`${SSO_PORTAL_ORIGIN}/portal/sign-in`);});
$('#sidebarSignOutButton')?.addEventListener('click',async()=>{try{await sessionRequest({action:'logout'});}catch{/* cookie is cleared locally */}lock();window.location.assign(`${SSO_PORTAL_ORIGIN}/portal/sign-in`);});
$('#refreshButton').addEventListener('click',()=>loadContext().catch(showError));
$('#dashboardRefresh')?.addEventListener('click',()=>{pages.invalidate('dashboard');loadRoute('dashboard',true).catch(showError);});
$$('[data-route]').forEach((button)=>button.addEventListener('click',()=>{loadRoute(button.dataset.route);document.body.classList.remove('nav-open');$('#sidebarToggle')?.setAttribute('aria-expanded','false');}));
$('#sidebarToggle')?.addEventListener('click',()=>{const open=document.body.classList.toggle('nav-open');$('#sidebarToggle').setAttribute('aria-expanded',String(open));});
$('#sidebarClose')?.addEventListener('click',()=>{document.body.classList.remove('nav-open');$('#sidebarToggle')?.setAttribute('aria-expanded','false');});
$('#sidebarBackdrop')?.addEventListener('click',()=>{document.body.classList.remove('nav-open');$('#sidebarToggle')?.setAttribute('aria-expanded','false');});
document.addEventListener('keydown',(event)=>{if(event.key==='Escape'&&document.body.classList.contains('nav-open')){document.body.classList.remove('nav-open');$('#sidebarToggle')?.setAttribute('aria-expanded','false');}});
let studentSearchTimer=null;
$('#studentSearch')?.addEventListener('input',()=>{clearTimeout(studentSearchTimer);studentSearchTimer=setTimeout(()=>{pages.invalidate('students');pages.loadStudents().catch(showError);},250);});
$('#studentSearchButton').addEventListener('click',()=>{pages.invalidate('students');pages.loadStudents().catch(showError);});$('#studentSearch')?.addEventListener('keydown',(event)=>{if(event.key==='Enter'){event.preventDefault();pages.invalidate('students');pages.loadStudents().catch(showError);}});$('#studentStatus').addEventListener('change',()=>{pages.invalidate('students');pages.loadStudents().catch(showError);});$('#studentClass').addEventListener('change',()=>{pages.invalidate('students');pages.loadStudents().catch(showError);});$('#studentRows').addEventListener('click',(event)=>handleStudentAction(event).catch(showError));$('#newStudentButton').addEventListener('click',()=>openStudentDialog());
$('#selfProfileForm').addEventListener('submit',async(event)=>{event.preventDefault();const payload={phone:$('#selfPhone').value.trim(),whatsappNumber:$('#selfWhatsapp').value.trim(),address:$('#selfAddress').value.trim(),emergencyContact:$('#selfEmergency').value.trim()};await write('profile.self.update',payload);});$('#selfPhotoFile').addEventListener('change',(event)=>handleSelfPhoto(event.target.files?.[0]));$('#signatureFile').addEventListener('change',(event)=>handleSignature(event.target.files?.[0]));$('#staffSearchButton').addEventListener('click',()=>{pages.invalidate('staff');pages.loadStaff().catch(showError);});
$('#allocationRefresh').addEventListener('click',()=>{pages.invalidate('catalog');pages.invalidate('allocations');pages.loadAllocations().catch(showError);});
$('#responsibilityClass').addEventListener('change',(event)=>pages.renderSelectedResponsibilities(event.target.value));$('#printClassResponsibilities').addEventListener('click',()=>pages.printResponsibilities('class'));$('#printSubjectResponsibilities').addEventListener('click',()=>pages.printResponsibilities('subjects'));
$('#staffStatus').addEventListener('change',()=>pages.loadStaff().catch(showError));
$('#registrationStatus').addEventListener('change',()=>pages.loadRegistrations().catch(showError));
$('#registrationDialogCancel').addEventListener('click',()=>{if(!registrationReview?.busy) closeRegistrationDialog();});
$('#registrationDialog').addEventListener('cancel',(event)=>{event.preventDefault();if(!registrationReview?.busy) closeRegistrationDialog();});
$('#staffRows').addEventListener('click',(event)=>handleStaffAction(event).catch(showError));$('#profileDialogClose').addEventListener('click',closeProfileDialog);$('#profileDialog').addEventListener('cancel',closeProfileDialog);$('#calendarRefresh').addEventListener('click',()=>{pages.invalidate('calendar');pages.loadCalendar().catch(showError);});

// confirmed:$('#transitionConfirm').checked
window.RegistryApp={write,loadRoute,reviewRegistration,endAllocation,openProfileDialog,async openStudentClass(classKey){await loadRoute('students');const select=$('#studentClass');select.value=classKey;pages.invalidate('students');await pages.loadStudents();}};
async function bootstrap(){
  setSsoPending('Connecting to Staff Portal…','Connecting to your secure school session.');
  const query=new URLSearchParams(window.location.search);
  const hasCallback=query.has('code')||query.has('error')||query.has('code_error');
  try{
    if(!hasCallback){
      try{
        const context=await getSession();
        try{sessionStorage.removeItem(SSO_RECOVERY_KEY);}catch{}
        applyContext(context);
        await loadRoute(defaultRoute(),true);
        return;
      }catch(error){
        if(error.code==='STAFF_SUSPENDED')throw error;
        /* no active Central Registry session cookie yet - trigger SSO immediately */
        await beginSso();
        return;
      }
    }
    const exchanged=await exchangeSsoCallback();
    if(exchanged?.ok){
      try{sessionStorage.removeItem(SSO_RECOVERY_KEY);}catch{}
      applyContext(exchanged.context || await getSession());
      await loadRoute(defaultRoute(),true);
      return;
    }
    try{
      const context=await getSession();
      try{sessionStorage.removeItem(SSO_RECOVERY_KEY);}catch{}
      applyContext(context);
      await loadRoute(defaultRoute(),true);
      return;
    }catch(error){
      if(error.code==='STAFF_SUSPENDED')throw error;
      /* no Central Registry session cookie yet - auto initiate SSO handoff */
    }
    await beginSso();
  }catch(error){
    clearSsoTransaction();
    if(error.code==='STAFF_SUSPENDED')return showSsoFailure(error);
    try{
      const context=await getSession();
      window.history.replaceState({},document.title,`${window.location.pathname}${window.location.hash}`);
      try{sessionStorage.removeItem(SSO_RECOVERY_KEY);}catch{}
      applyContext(context);
      await loadRoute(defaultRoute(),true);
      return;
    }catch(sessionError){
      if(sessionError.code==='STAFF_SUSPENDED')return showSsoFailure(sessionError);
    }
    if(canRecoverSso(error)&&recoverSsoOnce())return;
    showSsoFailure(error);
  }
}
window.addEventListener('unhandledrejection',(event)=>{
  console.error('Unhandled rejection in Central Registry:',event.reason);
  if(!state.context) showSsoFailure(event.reason);
});
bootstrap();




