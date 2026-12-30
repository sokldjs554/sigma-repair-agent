"""이웃 기록이 조건을 잃은 룰을 가려내는지."""

from pathlib import Path

import pytest

from sigma_repair_agent.repair.judge import judge
from sigma_repair_agent.repair.neighbours import blank, lost_words, neighbours
from sigma_repair_agent.sigma.runner import Status, run_rule
from sigma_repair_agent.verdict import AttackCheck, BenignCheck, Evidence, Verdict, decide
from tests.logs_helper import make_store, process, rule

BASE = rule(
    "  img:\n    Image|endswith: '\\net.exe'\n"
    "  cli:\n    CommandLine|contains|all:\n      - '/delete'\n      - 'use'\n"
    "  other:\n    CommandLine|contains:\n      - 'share'\n      - 'z:'\n"
    "  condition: img and cli and other"
)


def test_only_letters_of_the_word_are_replaced() -> None:
    assert blank("net use /DELETE z:", "/delete") == "net use /qqqqqq z:"
    assert blank("net use -delete", "/delete") == "net use -qqqqqq"
    assert blank("net use", "/delete") == "net use"


def test_a_repair_that_lost_a_condition_matches_its_neighbour(tmp_path: Path) -> None:
    command = "net use /delete z: share"
    store = make_store(tmp_path, [process("C:\\x\\net.exe", command)])
    tests = dict(neighbours(BASE, store, tmp_path))
    # `share`와 `z:`는 하나만 있어도 되는 말이라, 하나를 바꿔도 원래 룰이 걸린다
    assert set(tests) == {"/delete", "use"}
    kept = BASE.replace("'/delete'\n", "'delete'\n")
    lost = BASE.replace("      - '/delete'\n", "")
    assert not run_rule(kept, tests["/delete"]).matches
    assert run_rule(lost, tests["/delete"]).matches
    assert not run_rule(lost, tests["use"]).matches
    near = list(tests.items())
    assert lost_words(kept, near, run_rule) == ()
    assert lost_words(lost, near, run_rule) == ("/delete",)


@pytest.mark.parametrize(
    ("hits", "benign_hits", "expected"),
    [(1, 0, Verdict.HOLD), (1, 2, Verdict.HOLD), (0, 0, Verdict.REJECT), (1, 99, Verdict.REJECT)],
)
def test_a_lost_condition_holds_but_never_softens_a_rejection(
    hits: int, benign_hits: int, expected: Verdict
) -> None:
    benign = (
        BenignCheck("a", Status.OK, benign_hits, 100, hits_before=0),
        BenignCheck("b", Status.UNVERIFIABLE, 0, 100),
    )
    target = AttackCheck("놓친 공격", Status.OK, hits)
    lost = judge(Evidence(target, (), benign, (), ("/delete",)))
    assert lost.verdict is expected
    assert any("CommandLine: /delete" in reason for reason in lost.reasons)
    # 잃은 것이 없으면 `decide` 그대로다. 측정 범위는 언제나 맨 앞에 남는다.
    plain = Evidence(target, (), benign)
    assert judge(plain) == decide(plain)
    assert lost.reasons[0] == decide(plain).reasons[0]
