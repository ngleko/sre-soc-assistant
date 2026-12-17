"""Pseudonymisation: what leaves the machine carries tokens; what comes back carries values."""

from __future__ import annotations

import pytest

from soc_assistant.config import Settings
from soc_assistant.triage import Triager
from soc_assistant.triage.guardrails import REDACTED
from soc_assistant.triage.pseudonymise import Vault
from soc_assistant.triage.schemas import Analysis, Behaviour, Hypothesis
from tests.test_triage import FakeLLM, kb, lab

NETWORKS = Settings(_env_file=None).internal_networks


def vault(entities: str = "Entities: host:srv-ssh-01, user:deploy, user:root") -> Vault:
    return Vault(NETWORKS).learn_users(entities)


def test_accounts_emails_internal_addresses_and_secrets_become_tokens() -> None:
    v = vault()
    text = (
        "Accepted password for deploy from 203.0.113.45; sudo by root; /home/deploy/.ssh; "
        "the deployment tool ran; mail to jane.doe@corp.example; peer 10.20.30.40; "
        "export AWS_KEY=AKIAIOSFODNN7EXAMPLE"
    )
    hidden = v.pseudonymise(text)
    for value in ("deploy ", "/deploy/", "jane.doe", "10.20.30.40", "AKIA"):
        assert value not in hidden
    assert "USER_1 from 203.0.113.45" in hidden  # the attacker's address stays in clear
    assert "/home/USER_1/.ssh" in hidden
    assert "the deployment tool" in hidden  # a word that contains the name is left alone
    assert "sudo by root" in hidden  # system accounts are the meaning, not personal data
    assert "EMAIL_1" in hidden
    assert "INTERNAL_IP_1" in hidden
    assert "SECRET_1" in hidden
    assert v.counts == {"USER": 1, "EMAIL": 1, "INTERNAL_IP": 1, "SECRET": 1}


def test_tokens_come_back_as_values_and_secrets_never_do() -> None:
    v = vault()
    v.pseudonymise("deploy at 10.0.0.7 used token=s3cr3t-value-123")
    assert v.reidentify("USER_1 on INTERNAL_IP_1 with SECRET_1, user_1 again") == (
        f"deploy on 10.0.0.7 with {REDACTED}, deploy again"
    )
    assert v.reidentify({"a": ["USER_1", 3], "b": "USER_9"}) == {"a": ["deploy", 3], "b": "USER_9"}


def test_the_same_value_gets_the_same_token() -> None:
    v = vault("Entities: user:deploy, user:deploy-ci")
    assert (
        v.pseudonymise("deploy-ci then deploy then deploy-ci") == "USER_1 then USER_2 then USER_1"
    )


@pytest.mark.parametrize(
    ("provider", "mode", "on"),
    [
        ("openai", "auto", True),
        ("ollama", "auto", False),
        ("ollama", "on", True),
        ("openai", "off", False),
    ],
)
def test_on_by_default_for_hosted_models_only(provider: str, mode: str, on: bool) -> None:
    settings = Settings(_env_file=None, llm_provider=provider, llm_pseudonymise=mode)
    assert settings.pseudonymising is on


def test_the_model_never_sees_the_account_and_the_analyst_does() -> None:
    incident = next(i for i in lab().incidents if "user:deploy" in map(str, i.entities))
    llm = FakeLLM(
        {
            Analysis: [
                Analysis(
                    summary="USER_1 logged in from 203.0.113.45 and started a miner.",
                    classification="true_positive",
                    hypotheses=[
                        Hypothesis(
                            statement="Account takeover of USER_1",
                            evidence=["E1"],
                            confidence="high",
                        )
                    ],
                    behaviours=[
                        Behaviour(description="Valid account USER_1 used", evidence=["E1"])
                    ],
                )
            ]
        }
    )
    settings = Settings(_env_file=None, llm_pseudonymise="on")
    triager = Triager(llm, kb(), settings)
    result = triager.assess(incident, lab().events_by_id)

    _, messages, _ = llm.calls[0]
    prompt = "\n".join(m.content for m in messages)
    assert "deploy" not in prompt.replace("deployment", "")
    assert "user:USER_1" in prompt
    assert "203.0.113.45" in prompt
    assert result.analysis.summary == "deploy logged in from 203.0.113.45 and started a miner."
    assert [h.statement for h in result.hypotheses] == ["Account takeover of deploy"]
    assert triager.pseudonyms["USER"] == 1
