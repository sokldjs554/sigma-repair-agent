"""시험용을 견주는 분석이 같은 회차끼리 짝을 짓는지."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import compare_methods as compare

A = {("x", "rename"): True, ("x", "relocate"): True, ("y", "rename"): False, ("z", "rename"): True}
B = {("x", "rename"): True, ("x", "relocate"): False, ("y", "rename"): True, ("z", "rename"): False}


def test_rounds_are_paired_one_by_one() -> None:
    made = compare.pair(A, B)
    assert (made["a"], made["b"], made["only_a"], made["only_b"]) == (3, 2, 2, 1)
    assert made["difference"] == 0.25
    assert made["low"] <= 0.25 <= made["high"]
    assert compare.pair(A, B) == made  # 다시 뽑아도 같은 구간이 나온다


def test_swapping_the_methods_flips_the_sign() -> None:
    assert compare.pair(B, A)["difference"] == -compare.pair(A, B)["difference"]
    same = compare.pair(A, A)
    assert (same["difference"], same["low"], same["high"]) == (0, 0, 0)


def test_denominator_is_what_the_original_rule_missed() -> None:
    """방식이 무엇을 고쳤든 분모는 같다. 채점 로그를 일부만 잡으면 고친 것이 아니다."""
    rounds = [
        {"kind": "rename", "first_hit": True, "scoring_hits": [True, True]},
        {"kind": "relocate", "first_hit": False, "scoring_hits": [True, False]},
        {"kind": "arg_order", "first_hit": False, "scoring_hits": []},
    ]
    run = {"items": {"x": {"rounds": rounds}}}
    keys = [("x", "rename"), ("x", "relocate")]
    assert compare.fixed(run, keys) == {("x", "rename"): True, ("x", "relocate"): False}
    missed = compare.missed_by_original("eval")
    assert len(missed) == 108
    measured = json.loads(compare.VARIANTS.read_text(encoding="utf-8"))["items"]
    assert not any(measured[i]["rounds"][k]["repair"]["own"] for i, k in missed)
