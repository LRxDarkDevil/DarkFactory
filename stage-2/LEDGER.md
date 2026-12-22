# Stage 2 requirements ledger

Status: open -> built (builder committed) -> verified (auditor passed on an exact commit).
Owner is the seat that builds the item. The auditor verifies every item.
Stage 1 items stay in force: see `stage-1/LEDGER.md`. Numbers continue from there.

| # | Part | Requirement | Owner | Status |
|---|---|---|---|---|
| 36 | all | Every stage 1 requirement still holds, apart from the changes below | builder | verified |
| 37 | Ecosystems | A package is ecosystem plus name; same names in two ecosystems are separate everywhere (releases, advisories, scans, exposures, plans) | builder | verified |
| 38 | Ecosystems | `ecosystem` optional in releases, advisories and scan entries, default `plain`; any other value is 422 | builder | verified |
| 39 | Ecosystems | Every record naming a package carries its ecosystem beside it | builder | verified |
| 40 | Ecosystems | A deployment's packages are ordered by ecosystem, then package | builder | verified |
| 41 | Ecosystems | `GET /exposures?ecosystem=`: filter, works with the other parameters; bad value is 422 | builder | verified |
| 42 | Versions | Version text over 64 characters or not of the package's ecosystem is 422 in releases, ranges and scans | builder | verified |
| 43 | Versions | Same version written differently is one version: already_released, scans, ranges, plan targets, introduced older than fixed | builder | verified |
| 44 | Versions | Records keep the text of the request that gave the version; an exposure and a deployment show the latest scan's text; an upgrade names the release as released | builder | verified |
| 45 | Versions | wren grammar and order | builder | verified |
| 46 | Versions | heron grammar and order | builder | verified |
| 47 | Versions | crane grammar and order | builder | verified |
| 48 | Plans | Slot counting: non-plain upgrades of one package to one version share a slot; each plain upgrade takes one; at most `slots` slots | builder | verified |
| 49 | Plans | Fewer than `slots` slots only when no further allowed upgrade closes an open exposure | builder | verified |
| 50 | Yanks | `POST /yanks`: feed only; optional ecosystem; answer names the release as released; 409 unknown_release and already_yanked; idempotent | builder | verified |
| 51 | Yanks | No plan upgrades to a yanked release; a scan may still report one | builder | verified |
| 52 | Freezes | `POST /freezes`: own team or ops; from at least day, until at least from; 404 for unknown or another team's; 201 body; idempotent | builder | verified |
| 53 | Freezes | No upgrade of a deployment on any day inside any of its freezes, both ends included | builder | verified |
| 54 | Upgrades | Import accepts a stage 1 export; packages are `plain`; the quarter continues; earlier responses repeat exactly as they were | builder | verified |
| 55 | Upgrades | Stage 2 export and import round trip yanks, freezes and ecosystems; a restart keeps them | builder | verified |
| 56 | Dashboard | `GET /dashboard` needs no token and loads nothing from another host | builder | verified |
| 57 | Dashboard | Every listed `data-testid` present with the stated content; summary and dates as plain decimal integers | builder | verified |
| 58 | Dashboard | Open, refresh (keeps token and filter), ecosystem select with five options, first 50 rows in API order | builder | verified |
| 59 | Dashboard | Token error state: visible message, no fleet data; hidden otherwise; no summary or exposure element visible before a successful open | builder | verified |
| 60 | Dashboard | Coherent, responsive and presentation-ready: clear initial, loading, empty, error and loaded states, keyboard and screen-reader usable, readable on a phone and a wide screen | builder | verified |
| 61 | Policy | The planner beats the stage 2 starting policy on loss, by a wide and repeatable margin over many seeds and lengths | builder | verified |
| 62 | - | Code stays modular and readable with the builder's own tests; no dead code left from the copy | builder | verified |

## Rulings

1. Stage 1 ruling 1 still applies: only answers from the `stale_time` step onward are remembered for a key.
2. The deployment named in a `POST /freezes` body is looked up at the state step, like the team in `POST /tokens`: its 404 comes after the body, key and `stale_time` checks and is remembered.
3. `from` below `day` and `until` below `from` are values out of range: `422 validation_failed` at the body step.
4. A repeated key compares the body as sent. Leaving `ecosystem` out and writing `"plain"` are different bodies.
5. When every slot is used, an upgrade that shares a slot already on the plan costs nothing. It is allowed, not required.

## Outcome

Accepted commit: a02fb6b6dc733364823d449583922869728ac02e, PASS by the auditor, items 36 to 62.
The API passed first at 6bd501b. The audit then found two item 59 faults in the dashboard at 73f4ec7 (an empty token and a non-ASCII token showed no proper error); both are fixed in the accepted commit.
Share of the starting policy's loss removed on 15 unseen seeds: 61.3 mean at 90 days, 47.6 at 45 days, 51.1 at 180 days, 57.9 at the largest volume.
