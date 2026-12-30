"""이웃 기록이 조건을 잃은 룰을 가려내는지."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from check_broadened import blank, neighbours

from sigma_repair_agent.sigma.runner import run_rule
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
