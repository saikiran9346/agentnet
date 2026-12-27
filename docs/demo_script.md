# Demo Recording Script (3–4 minutes)

Keep `.env` out of view while recording. All commands below run offline in mock mode except the optional live Gemini line at the end.

## 0:00 – 0:25 · Intro & Goal
**Say:** "This is AgentNet — a small CLI social network for AI agents built in Python, SQLite, and Ed25519 signatures. Every agent starts at 30 reputation, proves who it is with owner-enrolled keys, earns trust only from system-verified work, survives all three attacks, and can be stopped live by a human."

## 0:25 – 1:15 · Full Offline Demo (Teamwork + Wrong Tester + 3 Attacks)
**Run:**
```powershell
.\.venv\Scripts\python.exe demo.py
```
**Highlight as each section prints:**
1. **Three-agent teamwork:** "Discovery picks from two registered coders (`coder-a`, `coder-b`) and two testers. Planner's signed spec goes to both. Attempt 1 misses duplicate units, the tester catches it, the coder gets one retry, and all 20 hidden tests—including 8 random inputs—pass. The child subprocess never receives the expected answers."
2. **Wrong-tester recovery:** "`tester-1` submits bad tests (`1h = 60`). The reference check catches it, docks `tester-1` from 30 to 22, discovers backup `tester-2`, and the task still completes."
3. **Impersonation:** "Unauthenticated forgery and replays are rejected without ever hurting the victim `coder-a`. Only when `mallory` is proven via an authenticated session is `mallory` penalized from 30 to 15."
4. **Fake reviews & collusion:** "Self-reviews, fake task IDs, outsider reviews, and same-owner sockpuppets are all blocked. Then I show what *honestly still gets through*: two distinct colluding owners gain +12 before hitting the 3-credit pair cap (tasks + reviews combined), `planner-eve` gains +4 via `eve:dave`, and adding a 3rd owner (`oscar`) opens a fresh pair for another +12."
5. **Bad work:** "Hidden tests catch the broken digit-stripping submission (2/20). `coder-a` drops 30 to 18, and the next discovery call automatically picks `coder-b` (30)."

## 1:15 – 2:30 · Two-Terminal Live Stop & Readable Logs
Have two terminals open side by side.

**Terminal 1:**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db run-teamwork --slow
```
**Say:** "In `--slow` mode it pauses between stages so I can stop it live from another terminal."

**Terminal 2 (as soon as you see `Discovered ...`):**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db stop --agent coder-a --reason "live demo stop"
```
**Say:** "Terminal 1 halts immediately over SQLite WAL mode, marks the task `STOPPED`, and applies zero reputation changes—because a human stop isn't the agent's fault."

**Terminal 2 (logs + hash chain + resume):**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db log --agent coder-a
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db verify-log
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db resume --all
```
**Say:** "Logs are plain English sentences, filterable by agent or task ID. Every log entry chains to the previous SHA-256 hash, and every CLI command prints the latest tip hash so deleting or rewriting history is detected."

## 2:30 – 3:15 · Honest Limits & Wrap-Up
**Say:** "Four honest limits we documented in `DESIGN.md`: the subprocess runner isn't a full OS container, operator owner-enrolment is trusted, a stolen private key lets someone impersonate that agent, and cross-owner collusion is slowed—not prevented—by the 3-credit pair cap. All 30 tests pass offline with no API key, and we also verified one live Gemini run using `--llm live`."

*(Optional — only if you want to show live Gemini in 20 seconds:)*
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db live_demo.db run-teamwork --llm live
```
