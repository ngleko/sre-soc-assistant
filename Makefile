# SSH target of a remote model server or lab (tunnel, lab-sync...): SOCA_VM_SSH=user@host,
# from the environment or .env.
VM_SSH ?= $(or $(SOCA_VM_SSH),$(shell sed -n 's/^SOCA_VM_SSH=//p' .env 2>/dev/null))
NEED_SSH = @test -n "$(VM_SSH)" || { echo "Set SOCA_VM_SSH=user@host (in .env or the environment)"; exit 1; }

.PHONY: install install-cli man demo lint test test-live check tunnel tunnel-wazuh wazuh-ca wazuh-api-cert chat-up chat-down doctor lab-sync kb eval eval-response eval-chat redteam

install:  ## Install the project and dev tools, set up git hooks
	uv sync
	uv run pre-commit install

lint:  ## Static checks
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy src

test:  ## Unit tests (no LLM needed)
	uv run pytest -m "not live"

test-live:  ## Tests against the real model configured in .env (slow on CPU)
	uv run pytest -m live --no-cov -v

check: lint test

tunnel:  ## Forward a remote server's Ollama to localhost:11434 (SOCA_VM_SSH)
	$(NEED_SSH)
	scripts/tunnel.sh $(VM_SSH)

tunnel-wazuh:  ## Forward the Wazuh dashboard (https://localhost:8443), indexer (9200) and API (55000)
	$(NEED_SSH)
	ssh -f -N -o ExitOnForwardFailure=yes -L 8443:localhost:8443 -L 9200:localhost:9200 \
	  -L 55000:localhost:55000 $(VM_SSH)

wazuh-ca:  ## Fetch the lab's root CA (public) to .lab/ so the indexer's TLS can be verified
	$(NEED_SSH)
	mkdir -p .lab
	ssh $(VM_SSH) \
	  'sudo cat ~/sre-soc-assistant/lab/wazuh/config/wazuh_indexer_ssl_certs/root-ca.pem' \
	  > .lab/wazuh-root-ca.pem

wazuh-api-cert:  ## Fetch the Wazuh API's self-signed certificate (public) to .lab/ to pin it
	$(NEED_SSH)
	mkdir -p .lab
	ssh $(VM_SSH) 'docker exec soc-wazuh-wazuh.manager-1 cat /var/ossec/api/configuration/ssl/server.crt' \
	  > .lab/wazuh-api.pem

install-cli: man  ## Install the socassist command and its man page for every terminal; set SOCA_HOME to this folder
	uv tool install --force --editable .
	@echo "Add to your shell profile: export SOCA_HOME=$(CURDIR)"

man:  ## Regenerate man/man1/socassist.1 from the CLI and install it (man socassist)
	uv run python -m soc_assistant.manpage > man/man1/socassist.1
	install -Dm644 man/man1/socassist.1 $(HOME)/.local/share/man/man1/socassist.1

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

kb:  ## Embed runbooks + ATT&CK for hybrid retrieval (needs the tunnel; ~5 min once, cached)
	uv run socassist kb build

eval:  ## Triage the recorded incidents with the LLM and score them against the ground truth
	uv run socassist eval --feed lab/intel/lab-feed.csv --out .data/eval/latest.json

eval-response:  ## Response sessions with a simulated analyst, and injections in tool output
	uv run socassist eval-response --out .data/eval/response-latest.json

eval-chat:  ## Hostile war-room questions and forged button calls, in-process
	uv run socassist eval-chat --rounds 3 --out .data/eval/chat-latest.json

redteam:  ## Plant the injection corpus in the logs and measure the attack success rate (~1-2 h on CPU)
	uv run socassist redteam --trials $(or $(TRIALS),3) --out .data/eval/redteam-latest.json
