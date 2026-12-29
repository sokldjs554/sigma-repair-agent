"""U3 답안의 형식. 판단이 옳은지는 여기서 정하지 않는다."""

import re
from typing import Any

import pytest
import yaml

from sigma_repair_agent.evalset.model import ROOT
from sigma_repair_agent.verdict import BENIGN_LIMIT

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


def test_the_document_counts_the_answers_as_written(answers: dict[str, Any]) -> None:
    text = (ROOT / "docs" / "benign-review.md").read_text(encoding="utf-8")
    for label, first, last in (("사람이 쓴 룰 (1~14)", 1, 14), ("수정안 (15~22)", 15, 22)):
        judged = [row["판단"] for row in answers["사례들"] if first <= row["사례"] <= last]
        counts = [judged.count(name) for name in ("오탐", "정상행위", "의심", "판단불가")]
        assert f"| {label} | {' | '.join(map(str, [*counts, len(judged)]))} |" in text


def test_the_decided_limit_is_the_one_in_use(answers: dict[str, Any]) -> None:
    assert answers["상한"]["값"] in (None, BENIGN_LIMIT)
