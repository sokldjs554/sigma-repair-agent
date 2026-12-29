"""조건식에서 찾는 쪽과 예외 쪽을 가르는지."""

import pytest

from sigma_repair_agent.repair.condition import split_groups


@pytest.mark.parametrize(
    ("condition", "looked_for", "left_out"),
    [
        ("a", "a", ""),
        ("a and not b", "a", "b"),
        ("a and not 1 of f_*", "a", "f_x f_y"),
        ("all of f_* and not (a or b)", "f_x f_y", "a b"),
        ("a and not (b and not f_x)", "a f_x", "b"),
        ("not a and b", "b", "a"),
        ("(a or b) and not all of f_*", "a b", "f_x f_y"),
        ("a and NOT b", "a", "b"),
        ("a or (b and not a)", "a b", ""),
        ("1 of them", "a b f_x f_y", ""),
        (["a", "b and not f_x"], "a b", "f_x"),
    ],
)
def test_groups_are_split_by_how_the_condition_uses_them(
    condition: object, looked_for: str, left_out: str
) -> None:
    detection = {"a": {}, "b": {}, "f_x": {}, "f_y": {}, "condition": condition}
    assert split_groups(detection) == (looked_for.split(), left_out.split())
