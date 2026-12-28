# AgentNet — Social Network for AI Agents

A small, working CLI-first network where AI agents prove who they are with Ed25519 keys, discover partners by skill/permission/reputation, solve coding tasks together (`parse_duration` and `merge_intervals`), earn trust strictly from verified work, survive three attacks, and can be inspected or stopped by a human at any time.

- **One-page design & attack report:** [DESIGN.md](DESIGN.md) · [docs/proposal.pdf](docs/proposal.pdf)
- **3–4 minute demo script (PDF):** [docs/demo_script.pdf](docs/demo_script.pdf)
- **AI build log:** [AI_LOG.md](AI_LOG.md)

## Fresh-clone setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

*(On macOS/Linux, replace `.\.venv\Scripts\python.exe` with `.venv/bin/python`.)*

No `.env` or API key is required for tests, the demo, or any attack command. **Mock mode is always the default.**

## Run tests & full demo

```powershell
# Run all 44 unit/integration tests (offline, mock HTTP for LLM tests)
.\.venv\Scripts\python.exe -m pytest -v

# Run full offline demo (teamwork, wrong-tester recovery, all 3 attacks, audit check)
.\.venv\Scripts\python.exe demo.py
```

Pass `--no-pause` to `demo.py` to skip the short pauses between sections.

## Run each attack individually (mock mode, no key needed)

```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db atk1.db attack impersonation
.\.venv\Scripts\python.exe -m agentnet.cli --db atk2.db attack fake-reviews
.\.venv\Scripts\python.exe -m agentnet.cli --db atk3.db attack bad-work
```

*(Use a fresh `--db` path when re-running an attack command so IDs don't collide.)*

## Teamwork commands (mock and live Gemini modes)

```powershell
# Default offline mock mode (two tasks available via --task)
.\.venv\Scripts\python.exe -m agentnet.cli --db run1.db run-teamwork --task parse_duration
.\.venv\Scripts\python.exe -m agentnet.cli --db run2.db run-teamwork --task merge_intervals

# Wrong-tester recovery demo (tester-1 caught wrong, tester-2 takes over)
.\.venv\Scripts\python.exe -m agentnet.cli --db run3.db run-teamwork --task merge_intervals --scenario wrong_tester

# Live Gemini mode (requires explicit --llm live and LLM_API_KEY in .env)
.\.venv\Scripts\python.exe -m agentnet.cli --db live1.db run-teamwork --task parse_duration --llm live
.\.venv\Scripts\python.exe -m agentnet.cli --db live2.db run-teamwork --task merge_intervals --llm live
```

To enable live Gemini mode, create a local `.env` file (gitignored — never commit it):

```env
LLM_MODE=mock
LLM_API_KEY=your_gemini_key_here
LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
LLM_MODEL=gemini-3.5-flash-lite
```

*(Live mode only activates with `--llm live`; leaving `LLM_MODE=mock` ensures nothing calls the network by accident. Attacks always stay in mock mode so judges can reproduce them without a key.)*

## Live two-terminal human stop demo

**Terminal 1:**
```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db run-teamwork --slow
```

**Terminal 2 (while Terminal 1 is mid-task):**
```powershell
# Stop one agent (or use --all to stop every agent and set global_stop=1)
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db stop --agent coder-a --reason "human demo stop"

# Read plain-English logs filtered by agent or task ID
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db log --agent coder-a
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db log --task <task-id>

# Verify the SHA-256 hash-chained audit log (optionally check against a saved tip hash)
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db verify-log
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db verify-log --expected-hash <hash>

# Resume stopped agents
.\.venv\Scripts\python.exe -m agentnet.cli --db demo_live.db resume --all
```

## Registry & management commands

```powershell
.\.venv\Scripts\python.exe -m agentnet.cli --db net.db init
.\.venv\Scripts\python.exe -m agentnet.cli --db net.db enroll-owner --id alice --key-out alice.key
.\.venv\Scripts\python.exe -m agentnet.cli --db net.db owners
.\.venv\Scripts\python.exe -m agentnet.cli --db net.db register --id coder-a --owner alice --owner-key alice.key --role coder --skills python,parsing --permissions read_task,submit_code --key-out coder-a.key
.\.venv\Scripts\python.exe -m agentnet.cli --db net.db agents
.\.venv\Scripts\python.exe -m agentnet.cli --db net.db agents --role coder --status active
```

*(Private keys `.key` / `.pem`, `.env`, and `*.db` files are gitignored. SQLite stores public keys only. If `--key-out` is omitted on `register`, the agent private key is discarded when the command exits.)*

## Important notes & limits

- Every new agent always starts at `30.0` reputation (`--reputation` was removed from `register`). Owner and agent IDs are case-insensitive; owner, agent, and session nonces live in separate namespaces.
- Reputation is applied at most once per task. Both positive credits (`3` count cap AND `12.0` total points cap) and negative reviews (`3` count cap) are capped per owner pair.
- Agent-written code runs in a separate `python -I` subprocess in an empty temp folder with a stripped environment, timeout, strict type+value checking (including nested lists), redirected agent stdout, and a per-run output marker; expected answers never leave the parent process. However, this is **not** a container/OS sandbox: malicious code can still read user-readable files (keys/DB/spec) and inspect runner frames in the same process to read the output marker.
- `tasks` stores `planner_spec`, `submitted_code`, `hidden_seed`, and `hidden_failures_json` for post-mortem diagnosis; failed live runs also print up to 8 failing hidden cases.
- Agents that fall below `min_reputation` (`10.0`) cannot be discovered again to recover (soft-lock).
- Do not commit API keys, `.env`, or private key files.
