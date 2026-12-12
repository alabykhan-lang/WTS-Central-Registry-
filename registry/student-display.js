'use strict';

// Display-only normalization. Stored class identifiers and authorization scopes
// remain untouched. Stream classes retain their department in every label.
export function studentClassIdentity(value) {
  return String(value || '').trim().toLowerCase().replace(/[_\s]+/g, '').replace(/^kg-/, 'kg');
}
export function studentClassLabel(key, fallback = '') {
  const identity = studentClassIdentity(key || fallback);
  if (identity === 'ss1-general') return 'SS 1';
  if (identity === 'ss1-commercial') return 'SS 1 Business';
  if (identity === 'creche') return 'Creche';
  const match = identity.match(/^(kg|nursery|primary|jss|ss)-?(\d)(?:-?(arts|science|business|general))?$/);
  if (match) {
    const prefix = { kg: 'KG', nursery: 'Nursery', primary: 'Primary', jss: 'JSS', ss: 'SS' }[match[1]];
    const stream = match[3] ? ` ${match[3][0].toUpperCase()}${match[3].slice(1)}` : '';
    return `${prefix} ${match[2]}${stream}`;
  }
  return String(fallback || key || 'Not on file').trim().replace(/[-_]+/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}
export function studentMatchesClass(key, selected) {
  if (!selected) return true;
  const actual = studentClassIdentity(key);
  const requested = studentClassIdentity(selected);
  // A year-level choice includes its recorded streams, never another year.
  return actual === requested || (/^ss[123]$/.test(requested) && actual.startsWith(`${requested}-`));
}
