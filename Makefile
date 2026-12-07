.PHONY: install lint test test-live check tunnel tunnel-wazuh doctor lab-sync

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

tunnel-wazuh:  ## Forward the Wazuh dashboard to https://localhost:8443
	ssh -f -N -o ExitOnForwardFailure=yes -L 8443:localhost:8443 ubuntu@$${SOCA_VM_HOST:-vm-openstack}

lab-sync:  ## Copy lab/ to the VM (secrets, certificates and runtime data are never copied)
	rsync -a --exclude .env --exclude wazuh_indexer_ssl_certs/ --exclude internal_users.yml \
	  --exclude config/wazuh_dashboard/wazuh.yml --exclude runtime/ --exclude captures/ --exclude recordings/ --exclude runtime.archive/ \
	  lab/ ubuntu@$${SOCA_VM_HOST:-vm-openstack}:~/sre-soc-assistant/lab/

doctor:  ## Check the LLM backend end to end
	uv run socassist doctor --probe
