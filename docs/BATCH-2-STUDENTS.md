# Batch 2 — Central Registry Students page

## Scope

Students page only. No pupil records, scores, settings, allocations, term/session activation or result publication changed. No operational API/database calls, app/browser execution or emulator testing.

## Source findings and fixes

- Overlapping student loads cleared rows before awaiting responses, then appended into a shared table. Each load now snapshots its controls before awaits, has a request generation guard, and atomically replaces rows only for the latest response. Stable pupil IDs are deduplicated before display.
- The authorized response is narrowed by selected class, name/permanent-number search and status before paging. For year selections `ss1`, `ss2` and `ss3` only, the existing authorized students read receives an empty `classKey`, avoiding SQL's exact-class restriction, then `studentMatchesClass` narrows the returned pupils to that year and its streams. All other exact class filters are unchanged. Server authorization is unchanged; client filtering cannot widen it. The selected year remains part of the paging identity so switching years resets the page.
- Loading, empty, populated and error states are explicitly separated. Empty and paging elements honor `hidden` despite authored display rules. A failed load shows a retry instruction, not a false empty-results claim.
- Added 50-row pages with Previous/Next and visible filtered total/range/page count. Filtering resets to page 1. Opening/closing profiles does not append or reload list rows. When the authorized response contains at least 1000 pupils (the existing server cap), count text explicitly says counts cover the returned subset only and more permitted pupils may exist, including when local filtering finds zero matches.
- Capped responses with zero local matches keep the count/pagination container visible, so the subset warning is not hidden by its parent. Previous/Next are both disabled for this empty page. The empty message says “No matching students in returned subset; more permitted pupils may exist. Please narrow search to try again.” Uncapped empty responses retain the original empty message and hidden pagination.
- Student profiles now display returned gender, DOB field availability, and guardian phone, WhatsApp and email. Empty fields say Not recorded. Fields absent from the service projection say Unavailable, not falsely Not recorded. Stale profile/guardian responses are ignored after another pupil is opened or the dialog is closed.
- A profile read opens a loading dialog immediately, then either renders the current profile or settles to a visible failure with a Retry button. Current failures and success clear `aria-busy`; stale failures, successes and retry callbacks cannot overwrite a newer/closed dialog. Both student and staff async row handlers catch rejected actions. Existing profile permissions are preserved.
- A Students-specific class formatter displays KG 1, KG 2, Nursery 1, Primary 2, JSS 1, SS 2 Arts, etc., consistently across list, filter, profile and student class choices without rewriting identifiers.

## Important DOB limitation

The checked-in student-profile and student-read SQL projections do not expose date of birth. Admission-application SQL mentions it, but a verified canonical student-profile linkage was not established. DOB remains Unavailable under the current projection. This change does not infer DOB from age or admission date, and does not treat an unavailable projected field as proof that the school lacks it. DOB retrieval remains blocked until its authoritative stored source, canonical linkage and authorized read projection are established; no SQL/schema change is included.

## Verification

Source contracts were observed failing before the related fixes and passing afterward. Batch 1 source guards, Batch 2 list/profile source guards, module syntax checks and `git diff --check` passed. These checks are source-level only, not proof of actual screen behavior or school counts.

## Owner real-phone acceptance — pending

- With Active status and blank name search, filter KG 2: expect only KG 2 and total 45. Repeat filtering and searching; no duplicates or row-count growth.
- Open/close profiles repeatedly and verify the list and page remain stable.
- Verify a failed student/staff profile read settles visibly, Retry retries the same target, and delayed failures cannot replace a newer profile or reopen a closed dialog.
- Filter SS 1, SS 2 and SS 3 and confirm each includes only that year's authorized streams; check an exact stream filter remains exact. If the response reaches 1000 rows, verify the returned-subset count caveat.
- For a capped response with zero local matches, verify the subset warning and qualified empty message remain visible, with both paging buttons disabled. For an uncapped empty response, verify the original message and hidden paging remain unchanged. The second-correction source contract was observed RED before this fix and GREEN afterward; actual screen acceptance remains pending.
- Confirm loading/empty messages disappear when results are visible; an empty message appears only for a completed empty search.
- Verify Next/Previous, ranges and filtered total, plus uniform class display.
- Compare recorded profile gender and guardian contacts against the school's known record. DOB currently may show Unavailable as explained above.

Reference counts supplied by the owner, not independently verified: Creche 30; KG 1 46; KG 2 45; Nursery 1 52; Nursery 2 39; Primary 1 55; Primary 2 41; Primary 3 60; Primary 4 63; Primary 5 65; JSS 1 64; JSS 2 62; JSS 3 55; SS 1 61; SS 2 34; SS 3 23. Stated total: 795. No reference counts are hardcoded into application logic.
