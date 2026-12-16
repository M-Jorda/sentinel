# Usage: make <target>. `make up GPU=1` gives Ollama the NVIDIA GPU.

COMPOSE := docker compose
ifeq ($(GPU),1)
COMPOSE += -f docker-compose.yml -f docker-compose.gpu.yml
endif
RUN := $(COMPOSE) run --rm

# Read OLLAMA_MODEL from .env if present (used by pull-model).
-include .env

.PHONY: up down build logs migrate shell test lint format security check pull-model samples scss

# Create .env from the example the first time.
.env:
	cp .env.example .env

up: .env
	$(COMPOSE) up -d --build
	@echo "Health check: http://localhost:8000/health/"

down:
	$(COMPOSE) down

build: .env
	$(COMPOSE) build

logs:
	$(COMPOSE) logs -f

migrate: .env
	$(RUN) web python manage.py migrate

shell: .env
	$(RUN) web python manage.py shell

test: .env
	$(RUN) web pytest

lint: .env
	$(RUN) --no-deps web ruff check .
	$(RUN) --no-deps web ruff format --check .

format: .env
	$(RUN) --no-deps web ruff format .
	$(RUN) --no-deps web ruff check --fix .

security: .env
	$(RUN) --no-deps web bandit -r sentinel incidents evals scripts -q

# Everything to run before pushing: style, security, then the whole test suite.
check: lint security test

# Compile static/scss/sentinel.scss to static/css/sentinel.css (commit both).
scss: .env
	$(RUN) --no-deps web pysassc --style expanded static/scss/sentinel.scss static/css/sentinel.css

pull-model: .env
	$(COMPOSE) exec ollama ollama pull $(OLLAMA_MODEL)

# Regenerate the synthetic logs in samples/ (deterministic: same seed, same files).
samples: .env
	$(RUN) --no-deps web python scripts/generate_logs.py --out samples --seed 42
