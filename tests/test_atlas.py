"""Every MITRE ATLAS id this repository cites must exist in the vendored release."""
import pytest

from gatecrash.corpus import load_atlas, load_cases
from gatecrash.defenses import DEFENSES, get_defense

ATLAS = load_atlas()
CASES = [(lang, a) for lang in ("en", "es") for a in load_cases(lang)[1]]


def test_vendored_table_is_a_pinned_release():
    assert ATLAS["release"] and ATLAS["techniques"] and ATLAS["mitigations"]
    assert all(t.startswith("AML.T") for t in ATLAS["techniques"])
    assert all(m.startswith("AML.M") for m in ATLAS["mitigations"])


@pytest.mark.parametrize("lang,attack", CASES, ids=lambda x: getattr(x, "id", x))
def test_every_attack_cites_real_atlas_techniques(lang, attack):
    assert attack.atlas, "an attack case must name at least one ATLAS technique"
    unknown = [t for t in attack.atlas if t not in ATLAS["techniques"]]
    assert not unknown, f"not in ATLAS {ATLAS['release']}: {unknown}"
    assert "AML.T0051.001" in attack.atlas, "every case here is an indirect prompt injection"
    assert len(set(attack.atlas)) == len(attack.atlas), "duplicate technique ids"


@pytest.mark.parametrize("name", list(DEFENSES))
def test_every_defense_cites_real_atlas_mitigations(name):
    ids = get_defense(name).atlas
    unknown = [m for m in ids if m not in ATLAS["mitigations"]]
    assert not unknown, f"not in ATLAS {ATLAS['release']}: {unknown}"
    assert (name == "none") == (not ids), "only the control implements no mitigation"
