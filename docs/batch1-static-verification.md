# Batch 1 — Registry source-only verification

Scope: two white-on-white primary buttons, print confirmation, and loading covers only. No commit/push, deployment, application/browser/emulator execution, service requests, or school-data changes.

## Root causes and changes

- `styles.css` applies `.row-actions button { background:#fff }`, which outranks `.primary`'s dark background but leaves its white text. `registry-v2.css` now gives Registry primary row-action buttons an explicit dark/white pair. This reaches both generated Carry forward and Print subject teachers buttons. Stylesheet URL version updated in `index.html`.
- `printResponsibilities()` had no confirmation. It now returns on Cancel before changing print state or opening print. The existing `doTransition()` confirmation before calendar writes is unchanged.
- The decorative intro relied on requestAnimationFrame completion and a fade interval, with no independent deadline or loaded-context dismissal. It also locked document scrolling. Dismissal now removes the cover immediately and cancels pending work; a six-second timer and independent CSS visibility/pointer fallback bound it. Unlocked Registry pages hide the cover through CSS and `applyContext()` dismisses it. The decorative scroll lock is removed. Authentication access control is unchanged.
- `.student-class-prompt { display:grid }` could override the browser's ordinary `[hidden]` styling after existing page logic hides the loading prompt. Targeted `[hidden]` rules now keep the student prompt and result container hidden when requested; student fetching/filtering code is untouched.

## Static checks

- `node --test tests/registry-batch1-static-contract.mjs`: 4 source-contract checks pass. Checks were observed failing before the corresponding fixes. These read source text only; they do not execute application code.
- `node --check registry/app.js` and `node --check registry/pages.js`: pass.
- All three nonempty inline scripts in `index.html` passed `node --check` via stdin (parse only).
- `git diff --check`: pass.

## Limitations / owner phone acceptance

No rendered or runtime behavior is claimed verified. Owner must check on the real phone: both button labels readable, Cancel prevents carry-forward and print, confirmation precedes either action, intro never covers loaded pages, Skip works, and student loading placeholder disappears when results appear. No operational actions were performed to validate this work. Full existing suite was not run because it includes behavior/API-oriented scripts and unrelated legacy contracts.
