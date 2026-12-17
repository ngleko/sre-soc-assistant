# SSH target of the lab VM (NetBird name). Override with SOCA_VM_SSH=user@host.
VM_SSH ?= $(or $(SOCA_VM_SSH),leonce@lab-sre-llm.netbird.selfhosted)

.PHONY: install lint test test-live check tunnel tunnel-wazuh wazuh-ca wazuh-api-cert chat-up chat-down doctor lab-sync kb eval eval-response eval-chat redteam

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

tunnel:  ## Forward the VM's Ollama to localhost:11434 (optional when on the VPN)
	scripts/tunnel.sh $(VM_SSH)

tunnel-wazuh:  ## Forward the Wazuh dashboard (https://localhost:8443), indexer (9200) and API (55000)
	ssh -f -N -o ExitOnForwardFailure=yes -L 8443:localhost:8443 -L 9200:localhost:9200 \
	  -L 55000:localhost:55000 $(VM_SSH)

wazuh-ca:  ## Fetch the lab's root CA (public) to .lab/ so the indexer's TLS can be verified
	mkdir -p .lab
	ssh $(VM_SSH) \
	  'sudo cat ~/sre-soc-assistant/lab/wazuh/config/wazuh_indexer_ssl_certs/root-ca.pem' \
	  > .lab/wazuh-root-ca.pem

wazuh-api-cert:  ## Fetch the Wazuh API's self-signed certificate (public) to .lab/ to pin it
	mkdir -p .lab
	ssh $(VM_SSH) 'docker exec soc-wazuh-wazuh.manager-1 cat /var/ossec/api/configuration/ssl/server.crt' \
	  > .lab/wazuh-api.pem

chat-up:  ## Start the Mattermost war room on this machine (127.0.0.1:8065), create team, channels, bot
	lab/mattermost/bootstrap.sh

chat-down:  ## Stop the war room, keep its data (docker compose ... down -v erases it)
	docker compose --env-file lab/mattermost/.env -f lab/mattermost/docker-compose.yml down

lab-sync:  ## Copy lab/ to the VM (secrets, certificates and runtime data are never copied)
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
