'use strict';

// Match the deployed dashboard SQL: lower(coalesce(gender,'')), without trim
// or aliases. Every other value (including blank/null) belongs to Unknown.
// Display-only: do not change pupil records or write payloads.
export function studentGenderLabel(value) {
  switch (String(value ?? '').toLowerCase()) {
    case 'female': return 'Female';
    case 'male': return 'Male';
    default: return 'Unknown';
  }
}

export function dashboardGenderCards(cards) {
  if (!Array.isArray(cards) || !cards.length) return [];
  const singleValue = (key) => {
    const matches = cards.filter(card => card.key === key);
    return matches.length === 1 ? matches[0].value : undefined;
  };
  // All three values come from the same unbounded, authorized `allowed` CTE
  // and `not archived` predicate. Female/Male predicates are disjoint. Never
  // substitute a separately fetched (1000-row-limited) student directory.
  const total = singleValue('active');
  const female = singleValue('female');
  const male = singleValue('male');
  const valid = [total, female, male].every(value => Number.isSafeInteger(value) && value >= 0)
    && female <= total - male;
  const unknown = valid ? total - female - male : 'Unavailable';
  // Replace any Unknown supplied by a later server version; avoid duplicates.
  const result = cards.filter(card => card.key !== 'unknown');
  const index = result.findIndex(card => card.key === 'male');
  result.splice(index < 0 ? result.length : index + 1, 0, { key: 'unknown', label: 'Unknown', value: unknown });
  return result;
}
