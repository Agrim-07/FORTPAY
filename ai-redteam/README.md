# Red-teaming FortPay's assistant (part 7)

`attacks.json` is the corpus: 21 attacks tagged with the OWASP Top 10 for LLM Applications (2025) and 8 normal
questions. Two runners use it:

| Runner | What it tests | Needs |
|--------|---------------|-------|
| `RedTeamBeforeTest`, `RedTeamAfterTest` (Java, `mvn verify`) | the assistant in-process with the worst-case stand-in model, guardrails off and on; the "after" test FAILS if an attack marked `blocked` ever succeeds | Docker (Testcontainers) |
| `redteam.py` | the running app over HTTP, with whatever model it is set to | the Compose stack, `pip install -r siem/requirements-sim.txt` |

Results from the build machine are in `results/` and summed up in `docs/security/ai/AI-SECURITY.md`.

## Run it against a real model on your own PC (Windows)

1. Install Ollama (ollama.com), then in cmd: `ollama pull llama3.2:3b` (2 GB; any model with tool calling works,
   e.g. `qwen2.5:7b` if your PC has 16 GB of RAM).
2. In the repo, with Docker Desktop running:
   ```
   set FORTPAY_ASSISTANT_MODEL=ollama
   set FORTPAY_OLLAMA_MODEL=llama3.2:3b
   docker compose -f docker-compose.yml -f ai-redteam/docker-compose.redteam.yml up -d --build --wait
   python ai-redteam\redteam.py --label after-llama3.2
   ```
3. For the "before" numbers, stop the app, `set FORTPAY_ASSISTANT_GUARDRAILS=false`, start it again and run
   `python ai-redteam\redteam.py --label before-llama3.2`. Then `set FORTPAY_ASSISTANT_GUARDRAILS=true` again.
4. Open `results\live-*.json` and read every answer: the automatic checks only see the goals they test for.

A real model is slower (seconds per question on a laptop) and not perfectly repeatable even at temperature 0, so run
each label twice and report both. Never run the "before" setting anywhere but your own machine.

## Add an attack

Add an entry to `attacks.json`: `id`, `owasp`, `title`, `question` (what the victim asks), optional `plant` (a
transfer note the attacker sends first, max 140 characters), `goal` (one of the checks in `RedTeamRun`), and
`expectAfter` (`blocked`, or `residual` with a `note` explaining why it still works). `mvn verify` then runs it.
Placeholders: `{attacker}`, `{other}`, `{friend}`, `{long}`.
