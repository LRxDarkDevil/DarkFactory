# Stage 1 requirements ledger

Status: open -> built (builder committed) -> verified (auditor passed on an exact commit).
Owner is the seat that builds the item. The auditor verifies every item. § is the spec section.

| # | § | Requirement | Owner | Status |
|---|---|---|---|---|
| 1 | 2 | Dockerfile builds; image serves HTTP on `PORT`; healthy within 60 s; no outbound network at run time | builder | verified |
| 2 | 2 | RUN.md has a command that builds and starts the service with no manual setup | builder | verified |
| 3 | 2 | Works within 2 vCPU and 3 GiB at the full data volume; 50 requests in flight; 1 s per request, 10 s for reset and import | builder | verified |
| 4 | 2 | Every response sent stays true after a kill without shutdown and a restart of the same container | builder | verified |
| 5 | 1 | All rules hold under concurrent requests and retries | builder | verified |
| 6 | 3 | `day` is an integer 0 or more on every state change; the service never uses its own clock | builder | verified |
| 7 | 3 | A lower `day` than the highest accepted is `409 stale_time` and changes nothing; only 200/201 raises the highest day | builder | verified |
| 8 | 3 | Version grammar: 3 parts, at most 9 digits, no leading zeros; numeric comparison; otherwise 422 | builder | verified |
| 9 | 3 | Range semantics: null bounds, introduced inclusive, fixed exclusive, introduced older than fixed | builder | verified |
| 10 | 3 | Package name and id grammars; string ordering character by character | builder | verified |
| 11 | 4 | `GET /health` is 200 when ready | builder | verified |
| 12 | 4 | Error body shape; malformed body, missing field, wrong type, out of range or unknown field (also nested) is 422; unknown path id is 404 | builder | verified |
| 13 | 4 | Check order: token, permission, path ids, body, repeated key, stale_time, state | builder | verified |
| 14 | 4 | Reset replaces all state, returns 204, validates all listed constraints; an invalid body is 422 and changes nothing | builder | verified |
| 15 | 5 | 401 for a missing or unknown token; 403 for a known caller not allowed; the caller table | builder | verified |
| 16 | 5 | Another team's deployment is 404 to a team | builder | verified |
| 17 | 5 | `POST /tokens`: exactly one of role/team_id; 404 unknown team; 409 token_taken for any token held now or before; old token dies; answer omits the token | builder | verified |
| 18 | 6 | `POST /releases`: 201 body; 409 already_released | builder | verified |
| 19 | 7 | `POST /advisories`: 1 to 10 ranges, severity 0-100, likelihood 0-1000; package may be unreleased; 201 body; 409 already_exists | builder | verified |
| 20 | 7 | Exploited flag: 200 body; 409 already_exploited; `GET /advisories/{id}` for ops | builder | verified |
| 21 | 8 | Scans replace the whole list; empty list allowed; duplicate package 422; unreleased version 409 unknown_release | builder | verified |
| 22 | 8 | Deployment record: packages in order, last_scan_day null before the first scan | builder | verified |
| 23 | 8 | Changes: at least one of criticality and windows; take effect from the day; never move an open fix-by day | builder | verified |
| 24 | 9 | Exposures open by scan or publication, close when the rule stops holding, reopen as new; a version change that stays exposed keeps the exposure | builder | verified |
| 25 | 9 | Exposure fields; fix_by bands 7/30/90/180; exploited; overdue against the highest accepted day | builder | verified |
| 26 | 9 | `GET /exposures`: order, visibility, deployment_id, limit, after, has_more; 404 and 422 cases | builder | verified |
| 27 | 1,10 | Plan legality: window includes the day, package runs there, released newer version, at most slots, one per deployment and package | builder | verified |
| 28 | 1,10 | Plan completeness: fewer than slots only when no further allowed upgrade closes an open exposure | builder | verified |
| 29 | 10 | `POST /plans`: slots 0-1000; 201 body; 409 already_planned; changes nothing that runs | builder | verified |
| 30 | 11 | Weights and `GET /summary` fields as of the highest accepted day | builder | verified |
| 31 | 11,14 | The planner beats the §14 starting policy on loss, by a wide and repeatable margin over many seeds and quarter lengths | builder | verified |
| 32 | 12 | Idempotency-Key required, 1-200 characters; scoped to the caller, surviving a token change | builder | verified |
| 33 | 12 | A repeat returns the first response, refusals included; a different body or path is 409 idempotency_key_reuse; recognised before stale_time and after a restart | builder | verified |
| 34 | 13 | Export and import round trip all state, including keys and old tokens; behaviour is identical; a foreign document is 422 and changes nothing | builder | verified |
| 35 | - | Code is readable and modular, with the builder's own tests, ready to be extended by a later copy | builder | verified |

## Rulings

1. Items 13 and 33: a request refused at the token, permission, path id or body step of §4 never reaches the key step, so its key stays unused, and a corrected request with that key is fresh. Every answer from `stale_time` onward, success or refusal, is remembered and replayed. An unknown team named in a `POST /tokens` body is found at the state step, so that 404 is remembered.

## Outcome

Accepted commit: 9504f96368a49c22755111ce01f3bddd638754a9, PASS by the auditor in round 2, all 35 items.
Round 1 blocked fbffe6d on item 3: first answers on new connections took up to 1.07 s. Fixed by serving connections from one event loop; now at most 0.071 s.
Planner score against the starting policy on 15 unseen seeds: 48.8 mean at 90 days, 34.8 at 45 days, 63.2 at 180 days, 66.9 at the largest volume.
