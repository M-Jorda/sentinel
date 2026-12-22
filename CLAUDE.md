# Sentinel — project rules for Claude Code

## Context
I am a junior developer (École 42, strong C/C++ and TypeScript, **beginner-to-intermediate Python**).
I am building this project to apply for a Junior AI Engineer role (Python, Django, Celery,
PostgreSQL, Redis, Docker, LangGraph/MCP, local + cloud LLMs, LLM output verification).
**The goal is for me to learn Python and Django while building, and to be able to explain
and defend every line in a technical interview.** A finished project that I cannot explain is a failure.

## Division of work (most important rule)
**I write these parts myself. You do NOT implement them, even if asked casually:**
- Django models of the domain (`incidents/models.py`, `evals/models.py`) — you may review them
- The SSH `auth.log` parser (`incidents/parsers/ssh.py`)
- Detection rules (`incidents/detection.py`)
- The briefing verifier (`incidents/verification.py`)
- Deterministic scoring in the benchmark (`evals/scoring.py`)
- The test cases for all of the above

For these parts, you:
1. Create the file with function signatures, type hints, docstrings and `raise NotImplementedError`.
2. Add a `# TODO(melchior):` comment listing the edge cases I should think about (do not write the tests).
3. Wait for me. When I say "review", review my code: bugs, edge cases, non-idiomatic Python
   (explain the idiomatic version and *why*), Django best practices. Do not rewrite it unless I ask.

**You may write:** Docker/Compose, settings, Celery wiring, the LLM client layer, Django views,
forms, URLs, templates, CSS/SCSS, JS charts, the synthetic data generator, the nginx parser
(as a reference example for me), CI, and tests for the parts you wrote.

## Teaching mode
- When you use a Python or Django idiom I may not know (comprehensions, dataclasses, context managers,
  `select_related`, QuerySet laziness, migrations, signals, typing), explain it in 1–3 lines.
- Prefer simple, explicit code over clever code. No unnecessary abstraction.
- At the end of each phase, give me: how to run it, what to check by hand, and 3 questions
  an interviewer could ask me about this phase.

## Workflow
- Work phase by phase (see `PLAN.md`). **Stop at the end of each phase** and wait for my go.
- Before writing code for a phase, show me a short plan (files, responsibilities) and wait for approval.
- Small commits, Conventional Commits style (`feat(incidents): ...`). I make the commits myself
  unless I ask you to.
- Never commit secrets. Config comes from environment variables; keep `.env.example` up to date.
- Code, comments, docs and commit messages in English.

## Tech constraints
- Python 3.12, Django 5.x, PostgreSQL 16, Redis 7, Celery 5, Docker Compose
- Ollama as a Compose service (default model: a small one, e.g. `llama3.2:3b` or `mistral`)
- Optional cloud providers (Anthropic, Gemini) enabled only if their API key is set
- `pydantic` v2 for LLM output schemas, `httpx` for HTTP
- `pytest` + `pytest-django`, `ruff` for lint and format
- Frontend: Django templates, vanilla JS, Chart.js, SCSS (django-sass-processor or a simple sass build)
- LangGraph is allowed for the investigation agent (step 1), but the loop is written by hand first (`incidents/agent/loop.py`) and LangGraph is compared against it. No LangChain.

## Security principles (the domain is security, act like it)
- **Log content is untrusted input.** An attacker controls SSH usernames and HTTP user-agents.
  Never put log text into the system prompt; pass it as clearly delimited data, and treat any
  instruction found inside it as data.
- The LLM only receives facts already extracted from the database, never raw files.
- A briefing is shown to the user **only if it passes verification**: every IP, event ID,
  count and timestamp it cites must exist in the database. Otherwise: one retry with the
  verification errors fed back, then status `rejected`, shown as such in the UI.
- Escape all output in templates (no `|safe` on LLM text).