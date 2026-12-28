# Demo Recording Script (3–4 minutes, Mock Mode)

Keep `.env` out of view while recording. Every command below runs offline in mock mode with no API key required.

## 0:00 – 0:25 · Intro & Architecture
**Say:** "This is AgentNet — a small CLI social network for AI agents built with Python, SQLite (WAL), Ed25519 signatures, and pytest. Every agent starts at fixed reputation 30 with owner-enrolled keys, earns trust only from verified work, survives three attacks, and can be stopped live by a human. It is task-driven via `TaskSpec` and supports two tasks (`parse_duration` and `merge_intervals`) without task-specific code in the core modules."

## 0:25 – 1:30 · Full Offline Demo (Teamwork + Wrong Tester + 3 Attacks)
**Run:**
```powershell
.\.venv\Scripts\python.exe demo.py
```
**Highlight as each section prints:**
1. **Three-agent teamwork (`parse_duration`):** "Discovery picks from two registered coders (`coder-a`, `coder-b`) and two testers. The planner's signed spec is combined with official `TaskSpec` requirements so rules can't be dropped. Attempt 1 misses duplicate units, the tester (checked for ≥4 distinct cases + ≥1 error case against the parent reference) catches it, the coder gets one retry, and all 20 hidden tests—12 fixed plus 8 random using a fresh logged seed—pass. The child subprocess never receives expected answers."
2. **Wrong-tester recovery:** "`tester-1` submits bad tests (`1h = 60`). Reference check catches it, docks `tester-1` from 30 to 22, discovers backup `tester-2`, and the task still completes."
3. **Impersonation:** "Unauthenticated forgery and replays are rejected without hurting victim `coder-a`. Only after `mallory` proves identity via an Ed25519 challenge-response session is `mallory` penalized from 30 to 15."
4. **Fake reviews & collusion (single DB, zero copied scores):** "Same-owner, self, fake-task, and outsider reviews are all blocked. Cross-owner collusion is capped at 3 positive credits AND 12.0 points per owner pair (and 3 negative reviews max). We show honestly what still gets through: `eve+mallory` hits +12.0 (30→42) before capping, `planner-b-eve` reaches 38 via `eve:dave`, and a 3rd owner (`oscar`) unlocks another +12.0 (42→54)."
5. **Bad work:** "Hidden tests catch the broken digit-stripping submission (`2/20`–`5/20` depending on random seed). `coder-a` drops 30 to 18, and the next discovery call automatically picks `coder-b` (30)."

## 1:30 – 1:55 · Second Task (`merge_intervals`, Mock Mode)
**Run:**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db task2_demo.db run-teamwork --task merge_intervals
```
**Say:** "Adding a second task—merging overlapping or touching booking slots—took zero changes to `teamwork.py`, `llm.py`, `sandbox.py`, or `reputation.py`. Attempt 1 forgets touching slots (`<` instead of `<=`), the tester catches it, retry passes 20/20 hidden tests, and strict nested type checking rejects `[[True, 2]]` or `[[1.0, 2]]` against `[[1, 2]]`."

## 1:55 – 3:00 · Two-Terminal Live Stop & Hash-Chained Logs
Open two terminals side by side.

**Terminal 1:**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db run-teamwork --task parse_duration --slow
```
**Say:** "In `--slow` mode it pauses between stages so a human can stop it live from another terminal."

**Terminal 2 (as soon as you see `Discovered ...`):**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db stop --agent coder-a --reason "live demo stop"
```
**Say:** "Terminal 1 halts immediately over SQLite WAL mode, marks the task `STOPPED`, and applies zero reputation changes."

**Terminal 2 (logs + hash chain + resume):**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db log --agent coder-a
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db verify-log
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db resume --all
```
**Say:** "Logs are plain English sentences filterable by agent or task ID. Each row chains the previous SHA-256 hash, and CLI commands print the latest tip hash so edits and deletions are detected."

## 3:00 – 3:40 · Honest Limits & Wrap-Up
**Say:** "Four honest limits verified by external probes and listed in `DESIGN.md`: the subprocess runner isn't an OS container (it can read files), same-process frame inspection can still read the stdout marker, agents below 10.0 reputation are soft-locked with no recovery path, and the owner-pair cap slows—but doesn't prevent—collusion across extra owners while also slowing honest repeat collaboration. All 44 tests pass offline in mock mode, and both tasks also pass in live Gemini mode with `--llm live`."
