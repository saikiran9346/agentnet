# AI Log

An honest record of what AI generated, what went wrong, and what I changed or rejected.

## Planning (27 Dec 2026)

- **Generated:** Initial architecture plan, folder structure, 6-phase build plan, and 3 optional extra-feature ideas based on the problem statement PDF.
- **Changed by user:**
  1. Hidden tests: child process must never receive expected answers; it only evaluates inputs and returns outputs, and the parent compares them. Add randomly generated inputs and run in an empty temp folder. Explicitly document that this still does not prevent malicious code from reading files like keys or the database.
  2. Discovery: register at least two coders so selection is a real choice, and keep minimum reputation below the starting score of 30 so new agents can get work.
  3. Teamwork: make every agent's output matter—if the tester's tests fail, give the coder feedback and one retry; validate the tester's tests against a reference solution to catch a wrong tester.
  4. Reputation: replace `1/count` decay with a hard cap of at most 3 credits per owner pair, and ensure reviews always weigh less than hidden-test results.
  5. Collusion: explicitly show what still gets through, with before and after reputation scores.
  6. Extra feature: chose #3 (tamper-evident hash-chained audit log) and asked to print the latest hash after every run so deleting or rewriting history can be detected.
  7. Live LLM: use Gemini via its OpenAI-compatible endpoint, key supplied in `.env`, mock mode as default.

## Phase 1: Identity and Registry (27 Dec 2026)

- **Generated:** `.gitignore`, `requirements.txt`, `agentnet/__init__.py`, `agentnet/db.py`, `agentnet/audit.py`, `agentnet/crypto.py`, `agentnet/registry.py`, `agentnet/cli.py`, `tests/test_crypto.py`.
- **Issues / fixes:**
  - In initial Phase 1, `register_agent()` accepted any unverified `owner` string. After the user asked to check this, I added an `owners` table, operator `enroll_owner()` / `enroll-owner` CLI command, and required owner-signed authorization (`sign_owner_authorization` / `verify_owner_authorization`) with nonce replay protection and exact profile matching.
  - Added explicit test proving Ed25519 signature verification fails if any of `sender_id`, `msg_type`, `payload`, `nonce`, or `timestamp` is modified.
  - Updated CLI `register` output to explicitly state when the agent private key is discarded (not saved) vs. written to `--key-out`.
- **Changed / rejected by user:** Required owner key enrollment + signed owner authorization before starting Phase 2.

## Phase 2: Discovery and Teamwork (Mock) (27 Dec 2026)

- **Generated:** `agentnet/discovery.py`, `agentnet/sandbox.py`, `agentnet/llm.py`, `agentnet/teamwork.py`, `tasks/parse_duration/spec.py`, updated `agentnet/db.py` (`tasks` table) and `agentnet/cli.py` (`run-teamwork`), and `tests/test_discovery_teamwork.py`.
- **Issues / fixes:**
  - Initially duplicated the `parse_duration` reference solution as a string inside `agentnet/teamwork.py` to validate tester suites; simplified it to call `tasks.parse_duration.spec.reference_parse_duration` directly in the parent process so there is a single source of truth.
- **Changed / rejected by user:** Built to match the approved refinements: child process never receives expected answers, randomized hidden inputs, empty temp folder, honest file-access limitation comment, two coders registered (`coder-novice` at 30.0, `coder-pro` at 45.0) with `min_reputation=10.0`, tester checked against reference solution, and 1 coder retry using tester feedback.

## Phase 2 Fixes + Phase 3: Reputation and Attacks (27 Dec 2026)

- **Generated:** `agentnet/reputation.py`, `agentnet/attacks.py`, `tests/test_reputation_attacks.py`; updated `agentnet/db.py` (`reviews`, `owner_pair_credits`, `rejected_tester_id`), `agentnet/teamwork.py` (backup tester fallback), `agentnet/llm.py` (`tester_id`/`attempt`), `agentnet/cli.py` (everyone starts at `30.0`, two coders + two testers, `attack` subcommand), and `tests/test_discovery_teamwork.py` (spec pass-through spy test + backup tester test).
- **Issues / fixes:**
  - While drafting the same-owner sockpuppet scenario in `agentnet/attacks.py`, I temporarily wrote a `DELETE FROM agents` statement; I removed it immediately so every attack goes strictly through public APIs with no direct database edits.
  - First test run of `test_fake_reviews_and_collusion_pair_cap_and_honest_ring_gap` failed (`assert 40.0 == 36.0` for `planner-eve`). Investigating showed why: `planner-eve`'s task credit on Task 2 checked pair `eve:dave` (only 2/3 credits used), not `eve:mallory` (3/3 capped). Kept this real behavior and updated the test assertion with an explanation—it also highlights a real subtlety of pairwise caps in 3-agent teams.
- **Changed / rejected by user:** Added backup tester discovery when tester #1 is wrong, removed unearned `45.0` starting reputation (everyone now starts at `30.0`), verified planner spec reaches coder and tester verbatim, required impersonation to never penalize the victim (and penalize the attacker only when proven via authenticated session), shared the 3-credit owner-pair cap across tasks and reviews, and ensured attacks use public APIs only.

## Phase 4: Stop Control and Readable Logs (27 Dec 2026)

- **Generated:** `agentnet/control.py`, `tests/test_control_logs.py`; updated `agentnet/db.py` (WAL mode + busy timeout), `agentnet/crypto.py` (`AgentStoppedError` blocking stopped agents from sending messages), `agentnet/reputation.py` (skip reputation updates on stopped/interrupted tasks), `agentnet/teamwork.py` (`--slow` pauses, `on_progress`, automatic stop checking, saving interrupted tasks as `stopped`), `agentnet/audit.py` (`read_events` with `--task`/`--agent` filters and `format_event_plain`), and `agentnet/cli.py` (`stop`, `resume`, `log`, `run-teamwork --slow`).
- **Issues / fixes:**
  - First run of `test_mid_subprocess_stop_kills_running_child_process` failed because the SQLite connection created on the main thread was passed into the background thread; fixed by opening the second connection inside the worker thread.
  - First run of `test_readable_log_filters_by_task_and_agent` failed on an incomplete test assertion that forgot `task_finished` events list participants in `details["coder"]` rather than the plain-text line; fixed the assertion.
- **Changed / rejected by user:** Noted 3 extra limitations for Phase 6 `DESIGN.md`: operator owner-enrolment is trusted, a stolen private key lets someone pass as that agent, and cross-owner collusion is slowed rather than prevented.

## Phase 5: Live Gemini LLM Mode (27 Dec 2026)

- **Generated:** Updated `agentnet/llm.py` (Gemini OpenAI-compatible HTTP endpoint, default `mock`, markdown fence stripping, JSON extraction, retries on timeouts/429/5xx, secret scrubbing, daemon-thread polling so human stop interrupts waiting LLM calls), `agentnet/teamwork.py` (`LLMAPIError` handling as `api_error`), `agentnet/reputation.py` (no reputation change on `api_error`), `agentnet/cli.py` (`--llm mock|live`, default `mock`), and `tests/test_llm.py`.
- **Issues / fixes:**
  - `test_planner_spec_is_passed_verbatim_to_tester_and_coder` broke after adding `should_stop` keyword arg to `LLMClient` methods; updated `SpyLLM` to accept `**kwargs`.
  - First real live run with `gemini-2.5-flash` returned HTTP 404 saying the model is deprecated for new users and recommending `gemini-3.5-flash-lite`. The failure was caught cleanly as `API_ERROR` with no key leaked and no reputation changes. Updated `DEFAULT_GEMINI_MODEL` in `agentnet/llm.py` to `gemini-3.5-flash-lite` and re-ran live (`7/7` valid tester tests, `20/20` hidden tests passed, `COMPLETED`).
- **Changed / rejected by user:** Mock remains the default; live mode only runs with explicit `--llm live`. `.env` was never read, printed, or logged.

## Phase 6: Docs and Submission Verification (27 Dec 2026)

- **Generated:** `demo.py`, `README.md`, `DESIGN.md`, `docs/proposal.pdf` (1 page, ~187 KB, rendered via headless Edge), `docs/demo_script.md`, `docs/submission_notes.md`.
- **Issues / fixes:**
  - First render of `docs/proposal.pdf` spilled ~5 lines onto page 2; tightened page margins, font size, and table padding so it fits cleanly on 1 page.
- **Changed / rejected by user:** *(none — reviewed `AI_LOG.md` for accuracy; no invented rejections added)*

## v2 Security Hardening (TDD Pass, 27 Dec 2026)

- **Generated:** `tests/test_security_fixes.py` (10 failing tests written FIRST, confirmed 10/10 red), then fixes across `agentnet/db.py`, `agentnet/crypto.py`, `agentnet/registry.py`, `agentnet/control.py`, `agentnet/sandbox.py`, `agentnet/teamwork.py`, `agentnet/reputation.py`, `agentnet/attacks.py`, `agentnet/cli.py`, and updated `tests/test_discovery_teamwork.py`, `tests/test_llm.py`, `tests/test_reputation_attacks.py`, `DESIGN.md`, `docs/proposal.pdf`, and `README.md`.
- **Exploits closed (all verified with external probes):**
  1. Double `apply_task_reputation()` prevented via `tasks.reputation_applied`.
  2. Removed `reputation` parameter from `register_agent()` and `--reputation` from CLI `register` (fixed at `30.0`).
  3. Case-insensitive owner and agent IDs (`normalize_id`); separate `used_nonces.namespace` for `owner`, `agent`, and `session`.
  4. Negative reviews capped at `3` per owner pair.
  5. Total positive reputation capped at `12.0` points per owner pair across tasks and reviews (4-task collusion probe dropped from `+30.0` to `+12.0`).
  6. Strict Python type + value matching in `sandbox.py` (`True != 1`, `45.0 != 45`).
  7. Tester suites require at least 4 distinct inputs including at least 1 `raises` error case.
  8. Hidden tests default to fresh `secrets.randbits(32)` seed, saved on `tasks.hidden_seed` and logged in `audit_log`.
  9. Replaced manual `authenticated_sender` with a real Ed25519 challenge-response `sessions` table.
  10. `run_fake_reviews_attack()` runs all scenarios in a single database with zero copied scores (using `stop_agent`/`resume_agent` to rotate planners).
  - Hardened `sandbox.py` with redirected agent stdout and a per-run output marker (blocks accidental prints and naive spoofs).
- **Still succeeds (disclosed honestly):**
  - Child `python -I` process still reads user-readable files (`tasks/parse_duration/spec.py`, 3,448 bytes).
  - Frame-inspecting code (`inspect.currentframe().f_back`) still reads the per-run marker inside the same process and spoofs stdout (`1/1`).
  - Low-reputation soft-lock: `coder-a` hit `6.0` (`< 10.0`) after 3 bad tasks with no recovery path.
  - Cross-owner collusion across a 3rd enrolled owner (`oscar`) still adds another `+12.0` (`42.0 -> 54.0`).
- **Changed / rejected by user:** Chose strict-judge options 1 and 2 with TDD-first failing tests, leaving options 3–6 out for now.

## Options 3 & 4: TaskSpec Refactor & Cleanup (27 Dec 2026)

- **Live Gemini re-check:** Ran `run-teamwork --llm live` (`gemini-3.5-flash-lite`) against the stricter v2 tester and type-check rules before refactoring — passed first try (`7/7` valid tester cases, `20/20` hidden tests, seed `3149005861`, `coder-a 30.0 -> 40.0`, `planner-1 30.0 -> 34.0`, `tester-1 30.0 -> 35.0`).
- **Generated / refactored:** Added `agentnet/task_spec.py` (`RoleRequirement`, `TaskSpec`); moved `PARSE_DURATION_TASK` and task mock fixtures into `tasks/parse_duration/spec.py`; made `agentnet/llm.py` task-agnostic (zero `parse_duration` references); split `agentnet/teamwork.py` into small stage functions (`_discover_role`, `_send_and_verify`, `_run_planner_stage`, `_run_tester_stage`, `_run_coder_with_retry`); added shared `enroll_and_register()` helper in `agentnet/registry.py` reused by `cli.py` and `attacks.py`; noted in `DESIGN.md` that the owner-pair cap also slows honest repeat collaboration.
- **Issues / fixes:** `SpyLLM` in `tests/test_discovery_teamwork.py` needed to forward `task=kwargs.get("task")` when calling `super().write_tests` / `super().write_code`. Fixed; all 40 tests, `demo.py`, and all 3 attacks match prior results apart from random seeds and IDs (e.g., `bad-work` caught `2/20` vs `5/20` depending on random seed, with identical reputation drops).
- **Changed / rejected by user:** Requested no new tag until reviewing this refactor.

## Second Task: `merge_intervals` (27 Dec 2026)

- **Generated:** `tasks/merge_intervals/__init__.py`, `tasks/merge_intervals/spec.py` (`MERGE_INTERVALS_TASK`, reference solution, fixed + random hidden cases, mock replies with touching-interval bug on attempt 1), `tasks/__init__.py` (`TASKS` dict), `agentnet/cli.py` (`--task` flag on `run-teamwork`), and `tests/test_merge_intervals.py` (including nested list strict type matching test: `[[True, 2]]` and `[[1.0, 2]]` rejected against `[[1, 2]]`).
- **Core modules untouched:** Made **zero edits** to `agentnet/teamwork.py`, `agentnet/llm.py`, `agentnet/sandbox.py`, or `agentnet/reputation.py`.
- **Verification (44/44 pytest passing):**
  - Mock `parse_duration`: `COMPLETED` (`6/6` tester, retry, `20/20` hidden, seed `1822231436`).
  - Mock `merge_intervals`: `COMPLETED` (`6/6` tester, retry, `20/20` hidden, seed `3684674177`).
  - Live `parse_duration` (`gemini-3.5-flash-lite`): **`FAILED`** (`8/8` valid tester cases passed on attempt 1, but `14/20` hidden tests passed, seed `1896634438` → `coder-a 30.0 -> 18.0`, `planner-1 30.0 -> 29.0`, `tester-1 30.0 -> 33.0`). Reported honestly rather than hidden or re-rolled.
  - Live `merge_intervals` (`gemini-3.5-flash-lite`): **`COMPLETED`** (`8/8` valid tester cases, `20/20` hidden tests, seed `2065179795` → `coder-a 30.0 -> 40.0`, `planner-1 30.0 -> 34.0`, `tester-1 30.0 -> 35.0`).
- **Changed / rejected by user:** Re-rendered `docs/proposal.pdf` and tagged `v3-submittable` first (`c4b1e74`); no tag on `merge_intervals` commit until user checks.

## Live `parse_duration` Failure Diagnosis & Fix (27 Dec 2026)

- **Diagnosis of `task-c0594f4d` (`seed=1896634438`, `14/20`):**
  - Original generated code was **not saved** (temp DB deleted and `tasks` had no `submitted_code` column).
  - Reproducing all 20 hidden cases showed the **6** random valid cases (`'59 M'`, `'38 m  32H  51s'`, `'47 M 10S'`, `'9H 54 s'`, `'31 m'`, `'38 M'`) all had spaces *between* digit and unit, whereas the old prompt only said `"with optional spaces"` with examples like `'1h 30m 15s'`. Prompt audit also found `merge_intervals` didn't explicitly state zero-length `start == end` slots are valid.
- **Fixes (no weakened tests, no reference code in prompts):**
  - Added `planner_spec`, `submitted_code`, and `hidden_failures_json` columns to `tasks` in `agentnet/db.py` and printed up to 8 failing hidden cases in `agentnet/cli.py`.
  - Updated `agentnet/teamwork.py` to prepend `OFFICIAL TASK REQUIREMENTS` (`task.prompt`) before `PLANNER SPECIFICATION` so the planner cannot drop rules before reaching the coder and tester.
  - Tightened both `tasks/parse_duration/spec.py` and `tasks/merge_intervals/spec.py` prompts to cover every edge case tested by hidden checks.
  - Updated `tests/test_discovery_teamwork.py` to verify both official requirements and planner spec reach tester/coder, and that `planner_spec` + `submitted_code` + `hidden_failures_json` are stored in SQLite.
- **Verification:** `44/44` pytest passing. Ran `parse_duration` **live 3 times** (`gemini-3.5-flash-lite`) with no re-rolls:
  - Run 1 (`task-7e786b63`, seed `3164255799`): `9/9` tester, `20/20` hidden -> `COMPLETED`.
  - Run 2 (`task-777f1fa9`, seed `404160434`): `8/8` tester, `20/20` hidden -> `COMPLETED`.
  - Run 3 (`task-8cfc55ea`, seed `10530500`): `8/8` tester, `20/20` hidden -> `COMPLETED`.
- **Changed / rejected by user:** Updated docs + `docs/proposal.pdf` (1 page); no new tag yet until user checks.
