# Registry gender tidy — independent review required

Base: origin/main 92021e393a69a09ed08e06edfca91f092ef042fb.
Branch: fix/registry-tidy. No commit, push, deployment or SQL application.

## Root cause and provenance

`registry/pages.js:loadDashboard` rendered only the cards returned by the server. The server has active, Female and Male cards but no Unknown card; its active count includes all non-archived allowed pupils, including every other gender value. Directory rows rendered raw gender text, so blank values stayed blank and capitalization was not normalized.

Trace: loadDashboard -> read('dashboard') -> registryRequest('read',...) -> POST /api/registry-v2 -> school_registry_read_v2 -> school_registry_read_v2_unrestricted.

Live evidence: catalog-only read-only SELECT of pg_proc/pg_namespace and pg_get_functiondef in project `wuftzyeajmsxdrbwaawl`. No functional RPC invoked. Live unrestricted prosrc MD5 `50fbbfc99a7eace07a4429c03a2f4fd4` equals the complete checked-in function body in `supabase/migrations/20261209180000_registry_student_read_scope.sql`. Wrapper body MD5 `496b3a083296a765c9347c1bd010b93d`; wrapper retains auth and allocations/calendar authorization and delegates dashboard unchanged.

Dashboard `allowed` CTE uses school/stage/class read entitlements; counts have no LIMIT. Active, Female and Male all aggregate the very same allowed population with `not archived`. Female/Male compare `lower(coalesce(gender,''))` to distinct literals. They are disjoint. Therefore Unknown = active - female - male is exhaustive for every authorized scope. The separate students-list branch has LIMIT 1000 and is deliberately NOT used for dashboard counts. No server population defect found; no SQL draft required.

## Changes

- New display-only gender helper: Female/Male labels for exact lowercase SQL categories, Unknown for everything else (null, blank, unrecognized, whitespace-padded values). No trim or aliases, because those would disagree with deployed aggregates. No pupil data normalization/write.
- Dashboard adds exactly one Unknown card derived solely from its own aggregate response. Inputs must be unique, nonnegative safe integers with female <= total - male; invalid/missing/negative/overlapping totals show `Unavailable`, not a fabricated zero or clamped negative. Empty profile-only cards stay empty.
- Student directory uses the same exhaustive display classification.
- Cache-bust index -> app -> pages -> new helper.

The reported Primary 1 values 55 active / 26 Female / 23 Male imply 6 Unknown. These values were supplied by the request, not independently re-read as pupil data. Runtime/device acceptance remains pending; source-only checks cannot certify live displayed counts.

## Verification and limits

RED: `node tests/registry-gender-source-contract.mjs` failed at missing dashboardGenderCards call before implementation.
GREEN: same command passes; reads source text only (no app imports/evaluation, DOM, network or runtime app).
Syntax: `node --check registry/gender-display.js`, `node --check registry/pages.js`, `node --check registry/app.js` pass. `git diff --check` passes.

No browser, build, emulator, application runtime, sign-in, functional RPC, or operational data writes performed. Auth, scope enforcement, TestTeacher duties, allocation logic, all SQL and Stage C remain unchanged. Existing broader runtime suites were not run under the source-only boundary. Parent independent review must precede any commit/push. Real-device checks should confirm Primary 1 and other authorized scopes (including zero/Unknown-only populations) sum correctly and profile-only users retain their existing dashboard.
