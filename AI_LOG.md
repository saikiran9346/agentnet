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
- **Issues / fixes:** None during implementation; all 6 Phase 1 pytest checks and the CLI smoke test passed on the first run.
- **Changed / rejected by user:** *(none yet)*
