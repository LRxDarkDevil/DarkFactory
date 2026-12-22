# Stage 4 requirements ledger

Status: open -> built (builder committed) -> verified (auditor passed on an exact commit).
Owner is the seat that builds the item. The auditor verifies every item.
Items 1 to 81 stay in force: see the ledgers of stages 1 to 3. Numbers continue from there.

| # | Part | Requirement | Owner | Status |
|---|---|---|---|---|
| 82 | all | Every requirement of stages 1 to 3 still holds, apart from the changes below | builder | open |
| 83 | Revisions | `POST /advisories/{id}/amendments`: feed; `day` and at least one of `ranges` and `severity`, validated as in §7; new values from then on; idempotent | builder | open |
| 84 | Revisions | `POST /advisories/{id}/withdrawal`: feed; `day` only; the advisory exposes nothing from then on; idempotent | builder | open |
| 85 | Revisions | Amending, withdrawing or flagging a withdrawn advisory is `409 withdrawn` | builder | open |
| 86 | Revisions | The advisory record shows current ranges and severity, and always `amended_day` and `withdrawn_day` | builder | open |
| 87 | Late flags | `since` on a flag: integer 0 to `day`, else 422; before `published_day` is `409 before_publication`; `exploited_day` becomes `since`, or `day` without it | builder | open |
| 88 | Over time | Moments are ordered by day, then by acceptance order; what runs and what an advisory covers follow the last scan and amendment up to the moment | builder | open |
| 89 | Over time | An exposure runs from the moment rule 2 starts to hold until it stops, through scan, publication, amendment or withdrawal; `opened_day` is the day of its first moment; a gap makes a new exposure | builder | open |
| 90 | Over time | `fix_by` is `opened_day` plus the days for the advisory's severity on the day read | builder | open |
| 91 | Over time | Reads of the past show each day as known now, late scans and late flags included; weights use the severity, criticality and flag of the day | builder | open |
| 92 | Late scans | A scan may be up to 14 days below the highest accepted day; lower is `409 stale_time`; every other request keeps §3; a late scan never lowers the highest day | builder | open |
| 93 | Late scans | A late scan changes what runs only until the next later scan; `last_scan_day` is the highest scan day; opened days and later exposures are worked out again | builder | open |
| 94 | Known | `known` with `as_of` on `/exposures` and `/summary`: from `as_of` to the highest accepted day; anything else or without `as_of` is 422, checked after `as_of` | builder | open |
| 95 | Known | With `known`, the answer is as if the only requests were those accepted before the first accepted request with a day above `known`: scans, flags, amendments, withdrawals, changes and acceptances | builder | open |
| 96 | Acceptance | `POST /acceptances`: own team or ops; `until` at least `day`; 404 deployment; 409 not_exposed, unknown advisory included; 201 body with `from`; idempotent | builder | open |
| 97 | Acceptance | Every exposure record carries `accepted_until` for the day read: the highest `until` covering it, or `null` | builder | open |
| 98 | Acceptance | On an accepted day an exposure is not `overdue` and weighs 0, in lists, summaries and past reads | builder | open |
| 99 | Plans | Rule 4 does not count an exposure accepted on the plan's day; plans use the amended ranges and severities and ignore withdrawn advisories | builder | open |
| 100 | Failures | A failed upgrade leaves the deployment as last scanned; the service keeps planning from scans alone | builder | open |
| 101 | Upgrades | Import accepts a stage 3 export: nothing amended or withdrawn, no acceptances, the quarter continues, old responses repeat exactly | builder | open |
| 102 | Upgrades | After such an import, a scan dated before the document's highest day is `409 stale_time`, and `known` below it is 422; both limits survive a restart and a stage 4 export and import | builder | open |
| 103 | Upgrades | Stage 4 export and import, and a restart, keep everything readable with `as_of` and `known` | builder | open |
| 104 | Limits | Every request, `known` reads and late scans included, stays under 1 s at the largest volume over 180 days, also with 50 in flight | builder | open |
| 105 | Policy | The planner beats the stage 4 starting policy on loss, by a wide and repeatable margin, on every simulator profile and several lengths | builder | open |
| 106 | - | Code stays modular and readable with the builder's own tests; no dead code left from the copy; the dashboard still meets items 56 to 60 | builder | open |

## Rulings

1. The rulings of stages 1 to 3 still apply. Exports of stages 1 and 2 are still accepted, with their lower limit on `as_of`, and get the two limits of item 102 as well.
2. For a flag, `withdrawn` is checked first, then `already_exploited`, then `before_publication`.
3. The deployment in a `POST /acceptances` body is looked up at the state step, so its 404 comes after the body, key and `stale_time` checks and is remembered, and comes before `not_exposed`.
4. An acceptance belongs to the deployment and the advisory. It also covers a new exposure of the same pair that opens before `until`.
5. A late scan may name any version released by the time it arrives, whatever the release's day. Its requirements then count from the scan's day.
6. A late scan is accepted after the requests that raised the highest day, so `known` of an earlier day does not show it. Only accepted requests, not refusals or replays, move the point where `known` ends.
7. A plan is judged on the plan's own `day`: windows, freezes, acceptances and weights.
8. `known` is a parameter of `/exposures` and `/summary` only.
