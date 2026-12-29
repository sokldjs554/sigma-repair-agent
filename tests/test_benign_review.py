"""U3 답안의 형식. 판단이 옳은지는 여기서 정하지 않는다."""

import re
from typing import Any

import pytest
import yaml

from sigma_repair_agent.evalset.model import ROOT

TASKS = ROOT / "docs" / "tasks"
LABELS = {"오탐", "정상행위", "의심", "판단불가"}


@pytest.fixture
def answers() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load((TASKS / "U3-answers.yml").read_text(encoding="utf-8"))
    return loaded


def test_every_case_has_one_entry(answers: dict[str, Any]) -> None:
    text = (TASKS / "U3-cases.md").read_text(encoding="utf-8")
    cases = [int(n) for n in re.findall(r"^## 사례 (\d+)\.", text, re.MULTILINE)]
    assert cases and [row["사례"] for row in answers["사례들"]] == cases


def test_every_case_is_judged_with_a_reason(answers: dict[str, Any]) -> None:
    rows = answers["사례들"]
    unknown = {row["판단"] for row in rows if row["판단"]} - LABELS
    assert not unknown, f"정해 둔 넷에 없는 판단: {unknown}"
    blank = [row["사례"] for row in rows if not row["판단"] or not (row["이유"] or "").strip()]
    if blank:
        pytest.xfail(f"아직 적지 않은 사례: {blank}")


def test_the_limit_is_decided_with_a_reason(answers: dict[str, Any]) -> None:
    limit = answers["상한"]
    if limit["값"] is None or not (limit["이유"] or "").strip():
        pytest.xfail("상한을 아직 정하지 않았다")
    assert isinstance(limit["값"], int) and limit["값"] >= 0
