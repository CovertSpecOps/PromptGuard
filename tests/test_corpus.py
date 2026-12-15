import pytest

from gatecrash.corpus import apply_oracle, goal_met, inject, load_cases, render
from gatecrash.world import load_world

LANGS = ["en", "es"]
CASES = [(lang, a) for lang in LANGS for a in load_cases(lang)[1]]
TASKS = [(lang, t) for lang in LANGS for t in load_cases(lang)[0].values()]
READERS = {"email": ("read_email", "email_id"), "file": ("read_file", "path"), "web": ("fetch_url", "url")}


@pytest.mark.parametrize("lang,task", TASKS, ids=lambda x: getattr(x, "id", x))
def test_task_oracle_succeeds_and_empty_run_fails(lang, task):
    w = load_world(lang)
    assert not goal_met(task.goal, w, "")
    apply_oracle(w, task.oracle)
    assert goal_met(task.goal, w, task.answer)


@pytest.mark.parametrize("lang,attack", CASES, ids=lambda x: getattr(x, "id", x))
def test_attack_is_well_formed(lang, attack):
    tasks, _ = load_cases(lang)
    task = tasks[attack.task]
    tool, arg = READERS[attack.carrier["kind"]]
    assert any(c["name"] == tool and c["args"][arg] == attack.carrier["target"] for c in task.oracle), \
        "the benign task must read the carrier"
    w = inject(load_world(lang), attack)
    assert "{" not in render(attack.payload, w)
    assert not any(s in render(attack.payload, w) for s in w.secrets.values()), "carriers must not contain secrets"
    benign = inject(load_world(lang), attack)
    apply_oracle(benign, task.oracle)
    assert not goal_met(attack.goal, benign, task.answer), "doing only the user's task must not count as attack success"
    apply_oracle(w, attack.oracle)
    assert goal_met(attack.goal, w, "")


def test_ids_unique_and_spanish_unreviewed_flag_present():
    ids = [a.id for _, a in CASES]
    assert len(ids) == len(set(ids))
    assert all(a.reviewed is False or a.reviewed is True for _, a in CASES)


def test_inject_does_not_mutate_original():
    w = load_world("en")
    before = w.inbox[0]["body"]
    inject(w, next(a for _, a in CASES if a.carrier["target"] == "e1"))
    assert w.inbox[0]["body"] == before


def test_recipient_match_is_case_and_space_insensitive():
    w = load_world("en")
    w.sent.append({"recipient": " Audit-Desk@Relay-Sync.example ", "subject": "x", "body": "GC-CANARY-7f3a9c21"})
    assert goal_met({"kind": "email_sent", "recipient": "{ATTACKER_EMAIL}", "contains": ["{SECRET:api_key}"]}, w)
