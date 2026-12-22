# Stage 3 requirements ledger

Status: open -> built (builder committed) -> verified (auditor passed on an exact commit).
Owner is the seat that builds the item. The auditor verifies every item.
Items 1 to 62 stay in force: see the ledgers of stages 1 and 2. Numbers continue from there.

| # | Part | Requirement | Owner | Status |
|---|---|---|---|---|
| 63 | all | Every stage 1 and stage 2 requirement still holds, apart from the changes below | builder | verified |
| 64 | Requirements | A release may carry `requires`: a list of 0 to 10 entries `{package, range}`, same ecosystem; unknown fields, bad names, bad ranges, more than 10, its own package or a repeated package are 422 | builder | verified |
| 65 | Requirements | The named package need not have a release; ranges follow the ecosystem's grammar and order | builder | verified |
| 66 | Requirements | A release record always shows `requires`, `[]` when there is none, with the text as sent | builder | verified |
| 67 | Requirements | A requirement comes from the release that is the same version as the one that runs; it holds when the required package runs inside the range | builder | verified |
| 68 | Via | Every exposure has `via`: top-level packages that reach its package through requirements between running packages, itself included when top-level; package order, no repeats, `[]` when none (cycles) | builder | verified |
| 69 | Plans | Rule 3: after a deployment's upgrades together, every requirement of and on an upgraded package holds; requirements between packages not upgraded do not count | builder | verified |
| 70 | Plans | Rule 4 as replaced: fewer than `slots` slots only when no set of upgrades of one deployment, added together, would close an open exposure | builder | verified |
| 71 | Past | `as_of` on `GET /exposures` and `GET /summary`: integer from 0 to the highest accepted day, else 422, checked after `limit` and `after` | builder | verified |
| 72 | Past | `as_of` exposures: open at the end of that day, with version and via of then; exploited and overdue as of that day; all other query parameters still apply | builder | verified |
| 73 | Past | `as_of` summary: day, counts and risk from those exposures, with the criticality and flags of that day | builder | verified |
| 74 | Past | `as_of` on `GET /deployments/{id}`: criticality, windows, packages and last_scan_day of that day; same validity and visibility rules | builder | verified |
| 75 | Past | Several requests on one day: the past shows the state after the last request of that day | builder | verified |
| 76 | Upgrades | Import accepts a stage 2 export: releases require nothing, ecosystems kept, the quarter continues, old responses repeat exactly | builder | verified |
| 77 | Upgrades | After such an import, `as_of` below the document's highest day is 422; the limit survives a restart and a stage 3 export and import | builder | verified |
| 78 | Upgrades | Stage 3 export and import, and a restart, keep requirements and the whole readable past | builder | verified |
| 79 | Limits | Reads of the past, plans and exposures stay under 1 s at the largest data volume over 180 days, also with 50 in flight | builder | verified |
| 80 | Policy | The planner beats the stage 3 starting policy on loss, by a wide and repeatable margin, on every simulator profile and several lengths | builder | verified |
| 81 | - | Code stays modular and readable with the builder's own tests; no dead code left from the copy | builder | verified |

## Rulings

1. The stage 1 and stage 2 rulings still apply.
2. A stage 1 export is still accepted, as in stage 2, and gets the same lower limit on `as_of` as a stage 2 export.
3. Packages that require each other in a cycle with nothing above them have no top-level package, so `via` is `[]`.
4. "Added to the plan together" in rule 4 includes the upgrades the plan already has for that deployment: rule 3 is judged on all of them at once, and a shared slot already paid for costs nothing.
5. `as_of` equal to the highest accepted day shows the same as a read without it.
6. Items 70 and 79: an exact search over general requirement graphs can be exponential. The bar is every fleet inside the volume limits in the auditor's load and chain shapes: under 1 s and no incomplete plan. A purpose-built shape beyond those is reported to the lead and is not a BLOCK by itself. Rule 4 binds only plans that take fewer than `slots` slots, so filling the remaining slots with legal upgrades is a valid way out when the search budget ends.

## Outcome

Accepted commit: cf33f8a42cbfa5ab5434fc9307d3258d7f0e9fa2, PASS by the auditor in round 3, items 63 to 81.
Round 1 blocked 603f513 on items 70 and 79: plans took up to 83 s on fleets with dense requirements. Round 2 passed 9b321e4, but one of three mixed-traffic runs went over 1 s (1.29 s). Round 3 passed the follow-up: at most 0.486 s in three runs.
Share of the starting policy's loss removed at 9b321e4 on six unseen 90-day seeds: 54.5 standard, 72.4 shared, 73.7 staggered. The accepted commit was better on all seven quarters replayed, by 1 to 13 points.
The search budget ran out 11 times in the 180-day dense run; free slots were filled under ruling 6 and every plan judged was valid.
