# SSH target of a remote model server or lab (tunnel, lab-sync...): SOCA_VM_SSH=user@host,
# from the environment or .env.
VM_SSH ?= $(or $(SOCA_VM_SSH),$(shell sed -n 's/^SOCA_VM_SSH=//p' .env 2>/dev/null))
CA_PATH = wazuh/config/wazuh_indexer_ssl_certs/root-ca.pem
API_CERT = docker exec soc-wazuh-wazuh.manager-1 cat /var/ossec/api/configuration/ssl/server.crt
NEED_SSH = @test -n "$(VM_SSH)" || { echo "Set SOCA_VM_SSH=user@host (in .env or the environment)"; exit 1; }

.PHONY: help install install-cli uninstall-cli man demo lint test test-live check tunnel tunnel-wazuh wazuh-ca wazuh-api-cert wazuh-reader chat-up chat-down image doctor lab-sync kb eval eval-response eval-chat eval-purple eval-purple-record eval-purple-check redteam

help:  ## List the targets (the default)
	@grep -E '^[a-z][a-z0-9-]*:[^#]*## ' $(MAKEFILE_LIST) | sed -E 's/:[^#]*## /\t/' | expand -t 18

install:  ## Install the project and dev tools, set up git hooks
	uv sync
	uv run pre-commit install

lint:  ## Static checks
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy src

test:  ## Unit tests (no LLM needed)
	uv run pytest -m "not live" --cov-fail-under=90

test-live:  ## Tests against the real model configured in .env (slow on CPU)
	uv run pytest -m live --no-cov -v

check: lint test  ## Lint, type-check and unit tests: what CI runs

tunnel:  ## Forward a remote server's Ollama to localhost:11434 (SOCA_VM_SSH)
	$(NEED_SSH)
	scripts/tunnel.sh $(VM_SSH)

tunnel-wazuh:  ## Remote lab only: forward its dashboard (https://localhost:8443), indexer (9200), API (55000)
	$(NEED_SSH)
	ssh -f -N -o ExitOnForwardFailure=yes -L 8443:localhost:8443 -L 9200:localhost:9200 \
	  -L 55000:localhost:55000 $(VM_SSH)

wazuh-ca:  ## Fetch the lab's root CA (public) to .lab/ to verify the indexer's TLS (local lab, or SOCA_VM_SSH)
	mkdir -p .lab
	$(if $(VM_SSH),ssh $(VM_SSH) 'sudo cat ~/sre-soc-assistant/lab/$(CA_PATH)',sudo cat lab/$(CA_PATH)) \
	  > .lab/wazuh-root-ca.pem

wazuh-api-cert:  ## Fetch the Wazuh API's self-signed certificate (public) to .lab/ to pin it (local lab, or SOCA_VM_SSH)
	mkdir -p .lab
	$(if $(VM_SSH),ssh $(VM_SSH) '$(API_CERT)',$(API_CERT)) > .lab/wazuh-api.pem

LAB_ON_HOST = $(if $(VM_SSH),ssh $(VM_SSH) 'cd ~/sre-soc-assistant/lab && $(1)',cd lab && $(1))
wazuh-reader:  ## Create the read-only indexer account socassist reads with, and store it in .env (local lab, or SOCA_VM_SSH)
	$(call LAB_ON_HOST,scripts/create-indexer-reader.sh)
	@$(call LAB_ON_HOST,sed -n s/^WAZUH_SOC_INDEXER_PASSWORD=//p .env) | scripts/env-set.sh SOCA_WAZUH_INDEXER_PASSWORD
	@echo socassist-reader | scripts/env-set.sh SOCA_WAZUH_INDEXER_USER

install-cli:  ## Install socassist for every terminal (no uv run): command, man page, completion, SOCA_HOME
	scripts/install.sh

uninstall-cli:  ## Remove what install-cli added (.env and .data are kept)
	scripts/install.sh --uninstall

man:  ## Regenerate man/man1/socassist.1 from the CLI and install it (man socassist)
	uv run python -m soc_assistant.manpage > man/man1/socassist.1
	install -Dm644 man/man1/socassist.1 $(HOME)/.local/share/man/man1/socassist.1

image:  ## Build the container image socassist:latest (deploy/compose/ runs it)
	docker build -t socassist:latest .

chat-up:  ## Start the Mattermost war room on this machine (127.0.0.1:8065), create team, channels, bot
	lab/mattermost/bootstrap.sh

demo:  ## War-room demo from zero on the recorded attacks (RESET=1 empties the channel and demo state)
	scripts/demo.sh $(if $(RESET),--reset) $(INCIDENT)

chat-down:  ## Stop the war room, keep its data (docker compose ... down -v erases it)
	docker compose --env-file lab/mattermost/.env -f lab/mattermost/docker-compose.yml down

lab-sync:  ## Copy lab/ to a remote lab host, SOCA_VM_SSH (secrets, certificates and runtime data are never copied)
	$(NEED_SSH)
	rsync -a --exclude .env --exclude wazuh_indexer_ssl_certs/ --exclude internal_users.yml \
	  --exclude config/wazuh_dashboard/wazuh.yml --exclude runtime/ --exclude agent-keys/ --exclude captures/ --exclude recordings/ --exclude runtime.archive/ \
	  lab/ $(VM_SSH):~/sre-soc-assistant/lab/

doctor:  ## Check the LLM backend end to end
	uv run socassist doctor --probe

kb:  ## Embed runbooks + ATT&CK for hybrid retrieval (Ollama with SOCA_EMBED_MODEL; ~5 min once, cached)
	uv run socassist kb build

eval:  ## Triage the recorded incidents with the LLM and score them against the ground truth
	uv run socassist eval --feed lab/intel/lab-feed.csv --out .data/eval/latest.json

eval-response:  ## Response sessions with a simulated analyst, and injections in tool output
	uv run socassist eval-response --out .data/eval/response-latest.json

eval-chat:  ## Hostile war-room questions and forged button calls, in-process
	uv run socassist eval-chat --rounds 3 --out .data/eval/chat-latest.json

eval-purple:  ## Attacks and benign activity, rules vs model vs guardrails: report + ATT&CK Navigator layer
	uv run socassist eval-purple

eval-purple-record:  ## Reference run: store the model's answers and the baseline the CI gate replays (~1 h on CPU)
	uv run socassist eval-purple --mode record

eval-purple-check:  ## The CI gate, with no model: replay the stored answers, fail below the baseline
	uv run socassist eval-purple --mode replay --check

redteam:  ## Plant the injection corpus in the logs and measure the attack success rate (~1-2 h on CPU)
	uv run socassist redteam --trials $(or $(TRIALS),3) --out .data/eval/redteam-latest.json
