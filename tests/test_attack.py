"""ATT&CK catalogue: validation of technique ids and tactics from the official dataset."""

from __future__ import annotations

import pytest

from soc_assistant.attack import AttackCatalogue, TechniqueStatus, catalogue

TINY = AttackCatalogue(
    {
        "version": "test",
        "tactics": ["Initial Access", "Persistence", "Collection", "Exfiltration"],
        "techniques": {
            "T1560": {"name": "Archive Collected Data", "tactics": ["Collection"]},
            "T1002": {
                "name": "Data Compressed",
                "tactics": ["Exfiltration"],
                "revoked": True,
                "replaced_by": "T1560",
            },
            "T1099": {"name": "Old", "tactics": ["Persistence"], "deprecated": True},
            "T1190": {"name": "Exploit Public-Facing Application", "tactics": ["Initial Access"]},
        },
    }
)


def test_shipped_catalogue_is_a_full_release() -> None:
    attack = catalogue()
    assert len(attack) > 600
    assert attack.tactics[0] == "Reconnaissance"
    assert attack.tactics[-1] == "Impact"
    assert attack.name("T1110.001") == "Password Guessing"


@pytest.mark.parametrize(
    ("raw", "status", "effective"),
    [
        ("T1190", TechniqueStatus.VALID, "T1190"),
        (" t1190 ", TechniqueStatus.VALID, "T1190"),
        ("T1002", TechniqueStatus.REVOKED, "T1560"),
        ("T1099", TechniqueStatus.DEPRECATED, None),
        ("T9999", TechniqueStatus.UNKNOWN, None),
        ("T1190; DROP TABLE", TechniqueStatus.UNKNOWN, None),
    ],
)
def test_check(raw: str, status: TechniqueStatus, effective: str | None) -> None:
    result = TINY.check(raw)
    assert result.status is status
    assert result.effective_id == effective


def test_revoked_technique_takes_its_replacements_tactics() -> None:
    assert TINY.check("T1002").tactics == ("Collection",)


def test_normalise_replaces_drops_and_explains() -> None:
    kept, notes = TINY.normalise(["T1002", "T1560", "T9999", "T1099"])
    assert kept == ("T1560",)
    assert notes == [
        "T1002 is revoked, replaced by T1560",
        "T9999 dropped: unknown in ATT&CK test",
        "T1099 dropped: deprecated in ATT&CK test",
    ]


def test_tactics_come_back_in_kill_chain_order() -> None:
    assert TINY.tactics_of(["T1560", "T1190"]) == ("Initial Access", "Collection")


def test_wazuh_legacy_tactic_labels_are_not_trusted() -> None:
    """Wazuh 4.14 maps T1078 to 'Defense Evasion', a tactic ATT&CK v20 no longer has."""
    attack = catalogue()
    assert "Defense Evasion" not in attack.tactics
    assert "Defense Evasion" not in attack.tactics_of(["T1078"])
