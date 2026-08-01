# DarkState — common tasks.
#   make help    list every target
#   make up      build and start the full stack
#   make demo    start the stack and load the demo scenario

SHELL := /bin/bash
COMPOSE := docker compose
PY := python

.DEFAULT_GOAL := help
.PHONY: help up down restart logs ps clean demo seed seed-reset seed-verify \
        install test test-cov lint format dev-backend dev-frontend build health verify

# ── Stack ─────────────────────────────────────────────────────────────────────

help:  ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

up:  ## Build and start every service
	$(COMPOSE) up --build -d
	@echo ""
	@echo "  UI        http://localhost:3000"
	@echo "  API docs  http://localhost:8000/docs"
	@echo "  Neo4j     http://localhost:7474"

down:  ## Stop every service
	$(COMPOSE) down

restart:  ## Restart every service
	$(COMPOSE) restart

logs:  ## Follow logs from every service
	$(COMPOSE) logs -f

ps:  ## Show service status
	$(COMPOSE) ps

clean:  ## Stop everything and delete all data volumes
	$(COMPOSE) down -v
	@echo "All containers and volumes removed."

health:  ## Report backend dependency health
	@curl -s http://localhost:8000/health/detailed || echo "Backend is not responding."

verify:  ## Verify the running stack end to end (54 checks)
	$(PY) scripts/verify_stack.py

# ── Demo lab ──────────────────────────────────────────────────────────────────

demo: up seed  ## Start the stack and provision the demo IAM lab
	@echo ""
	@echo "Demo ready. Sign up at http://localhost:3000, then run a collection."

seed:  ## Provision the demo IAM lab into LocalStack
	$(PY) scripts/seed_localstack.py

seed-reset:  ## Tear the lab down and provision it again
	$(PY) scripts/seed_localstack.py --reset

seed-verify:  ## Report what the lab currently contains
	$(PY) scripts/seed_localstack.py --verify

# ── Development ───────────────────────────────────────────────────────────────

install:  ## Install backend and frontend dependencies
	cd backend && $(PY) -m pip install -r requirements.txt -r requirements-dev.txt
	cd frontend && npm install

dev-backend:  ## Run the API with autoreload
	cd backend && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

dev-frontend:  ## Run the UI dev server
	cd frontend && npm start

build:  ## Build the production frontend bundle
	cd frontend && npm run build

# ── Quality ───────────────────────────────────────────────────────────────────

test:  ## Run the backend test suite
	cd backend && $(PY) -m pytest

test-cov:  ## Run tests with a coverage report
	cd backend && $(PY) -m pytest --cov=app --cov-report=term-missing

lint:  ## Check formatting and lint rules
	cd backend && $(PY) -m ruff check app tests
	cd backend && $(PY) -m ruff format --check app tests

format:  ## Apply formatting and safe lint fixes
	cd backend && $(PY) -m ruff check --fix app tests
	cd backend && $(PY) -m ruff format app tests
