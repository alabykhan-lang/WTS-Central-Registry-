// Source-only checks: never import/execute the app or contact school services.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const css = read('registry-v2.css');
const html = read('index.html');
const app = read('registry/app.js');
const pages = read('registry/pages.js');

test('primary row actions override the legacy white background with an explicit colour pair', () => {
  assert.match(read('styles.css'), /\.row-actions button\{[^}]*background:#fff/);
  assert.match(css, /\.registry-shell \.row-actions button\.primary\s*\{[^}]*background:\s*#0b1f3a;[^}]*color:\s*#fff;/);
});

test('printing confirms before print state or the print dialog; calendar keeps its guard', () => {
  const print = pages.slice(pages.indexOf('export function printResponsibilities'), pages.indexOf('export async function loadCalendar'));
  assert.match(print, /if \(!window\.confirm\([^;]+\)\) return;[\s\S]*document\.body\.dataset\.printResponsibility = type;[\s\S]*window\.print\(\)/);
  assert.match(pages, /const doTransition = async \(payload, question\) => \{\s*if \(!window\.confirm\(question\)\) return;\s*try \{\s*await window\.RegistryApp\.write\('calendar.transition'/);
});

test('student loading placeholder honours hidden after rows are available', () => {
  assert.match(pages, /pNode\.hidden = Boolean\(hasQuery\)/);
  assert.match(css, /#studentPrompt\[hidden\],\s*#studentResults\[hidden\]\s*\{\s*display:\s*none\s*!important;/);
});

test('intro has CSS and timer fallbacks and cannot cover an unlocked page', () => {
  assert.match(html, /body:not\(\.locked\) \.portalIntro\{display:none!important\}/);
  assert.match(html, /@keyframes portalIntroDeadline\{to\{visibility:hidden;pointer-events:none\}\}/);
  assert.doesNotMatch(html, /classList\.add\('pintro-lock'\)/);
  assert.match(html, /function out\(\)\{[\s\S]*clearTimeout\(deadline\);[\s\S]*cancelAnimationFrame\(animationFrame\);[\s\S]*el\.remove\(\)/);
  assert.match(html, /deadline=setTimeout\(out,FULL\);\s*animationFrame=requestAnimationFrame\(frame\)/);
  const context = app.slice(app.indexOf('function applyContext'), app.indexOf('function applyContext') + 850);
  assert.match(context, /window\.portalIntroEnd\?\.\(\)/);
});
