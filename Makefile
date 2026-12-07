.PHONY: install lint test test-live check tunnel doctor

install:  ## Install the project and dev tools, set up git hooks
	uv sync
	uv run pre-commit install

lint:  ## Static checks
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy src

test:  ## Unit tests (no LLM needed)
	uv run pytest -m "not live"

test-live:  ## Tests against the real model (needs the tunnel; slow on CPU)
	uv run pytest -m live --no-cov -v

check: lint test

tunnel:  ## Forward the VM's Ollama to localhost:11434
	scripts/tunnel.sh

doctor:  ## Check the LLM backend end to end
	uv run socassist doctor --probe
