# FACTORY.md

Team Byte200: Muhammad Taha and Abdullah Khalid. Track: exposure.

## The factory in one paragraph

Three coding-agent seats share one BAND Desktop room. The lead turns each specification into a numbered ledger of testable requirements and never writes product code. The builder writes all the product code. The auditor writes its own checks from the specification before it sees any code, then answers PASS or BLOCK on one exact commit. The lead merges only a commit that the auditor passed.

## Seats

| Seat | Harness | Model | Owns |
| --- | --- | --- | --- |
| lead | Claude Code | claude-opus-5-6 | Ledger, handoffs, rulings, merges |
| builder | Codex | gpt-6.2-sol | All product code |
| auditor | Claude Code | claude-opus-5-6 | Independent checks, PASS or BLOCK |

The instructions for each seat are in `mandates/`.

## Design choices

- **The auditor is a different model family from the builder.** We wanted it to be less likely to share the builder's blind spots.
- **Checks come before code.** The lead sends the full specification and ledger to both seats at the same time.
- **Verdicts name one exact commit.** The auditor builds it from its own clean clone.
- **Each seat has its own clone.** No seat can overwrite another's work.
- **Fix rounds are limited.** After three rounds on one ledger item, the lead rules on it and writes the decision down.
- **Three seats, not four.** We planned a separate optimizer seat and dropped it to save setup time and usage. The builder tuned the planner instead, and the auditor measured it on seeds the builder had not used.

## What the run produced

All times are Pakistan time (UTC+5), 22 December 2026. We sent the task message at 13:53.

| Stage | Accepted | Time taken | Commit |
| --- | --- | --- | --- |
| 1 | 14:46 | 54 min | 9504f96 |
| 2 | 15:26 | 40 min | a02fb6b |
| 3 | 17:44 | 2 h 18 min, including two stops for usage limits | cf33f8a |
| 4 | Not accepted yet | Started at 17:44 | 63c67b3 on branch `stage-4-build` |

The first three stages took 3 h 51 min in total. Stages 1, 2 and 3 pass every supplied check in isolated mode: 8 of 8, 12 of 12 and 6 of 6.

On stage 3, the auditor replayed 90-day quarters against the accepted commit. The planner removed 57 to 59% of the starting policy's loss on the standard profile, 72 to 82% on shared and 74 to 81% on staggered, with two seeds for each.

## How it caught bad work

- **Stage 1, BLOCK:** the first request on a new connection could take more than 1 second under load. The builder replaced the web server and the next version passed.
- **Stage 2, early finding:** two kinds of bad token showed no message in the right place on the dashboard. The builder fixed both before its handoff.
- **Stage 3, BLOCK:** planning time grew about three times with each package added to a dependency chain, up to 24.3 seconds at 12 packages, against a 1-second limit. The builder's next handoff took 0.207 seconds at worst.
- **Stage 3, after a PASS:** the lead asked for one more round because one of three load runs had gone over 1 second. The version we merged peaked at 0.486 seconds.
- **Stage 4, BLOCK:** the first full version missed two time limits on a 180-day history. The auditor's timing checks passed on the next version, 63c67b3.

## Human actions during the run

These are all the actions we took after the task message.

| Time | What happened | What we did |
| --- | --- | --- |
| 14:05 | The builder asked for permission to start its test container and check that it was healthy | Approved that one command |
| 15:48 | The builder's Codex workspace ran out of usage | Signed in to our other ChatGPT workspace |
| 16:19 | The lead and the auditor reached the Claude 5-hour limit | Restarted the auditor after the reset, then sent it one message at 16:38 |
| 17:58 | The builder's Codex workspace ran out again | Changed ChatGPT workspace |
| 20:00 | The builder's Codex workspace ran out a third time | Changed ChatGPT workspace and restarted the builder |

The message at 16:38 was: "Your last turn failed because of a usage limit, which has now cleared. Handle the latest message addressed to you."

We gave no guidance about the code, the design or the checks.

## How to stand it up

1. Install BAND Desktop, Docker Desktop, Git, Python 3.12 or newer, Claude Code and Codex. On Windows, also install WSL2 with Ubuntu and turn on Docker's WSL integration.
2. Clone the challenge repository. In Ubuntu, create a Python virtual environment and install `harness/requirements.txt` and Playwright's Chromium.
3. Add a small `harness` command in Ubuntu that enters the challenge folder and runs `python -m harness`. Seats on Windows then run checks with `wsl -d Ubuntu harness run ...`.
4. Create the three seats in BAND Desktop, with each mandate as that seat's instructions. Set them to work without approval prompts, on a machine where that is acceptable.
5. Run the toy track in a practice room first. Continue once the auditor has given a verdict and the lead has started the next stage by itself.
6. Move all practice files away, check that saved agent memory is empty, and create a new result repository and room.
7. Send the lead one message with the folder paths, the track, the specification paths and how to run the checks.

## Cost

- We paid for one plan: Claude Pro, at $20 a month. It ran the lead and the auditor.
- The builder used ChatGPT team workspaces that are normally about $25 a month each. Ours were on a free promotion.
- We used no API keys.
- Tokens per model are in `usage.json`.

## What went wrong, and what we would change

- **Usage limits stopped seats four times.** Two Opus seats on one Claude Pro plan reached the limit about two and a half hours in. We would give the lead a smaller model or use a larger plan.
- **A failed turn does not recover by itself.** After the 16:19 stop, every seat was waiting for another one. We would add a recovery rule to the mandates.
- **One approval prompt got through.** We should have tested the builder's container commands in practice.
- **We ran part of the time on battery.** The laptop slowed down and timing checks failed that passed on mains power. The lead ruled that battery runs could not decide a verdict.
