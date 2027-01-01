"""저장된 실행 보고서 가운데 집계에 넣을 것을 고른다."""

import re
from collections.abc import Sequence
from pathlib import Path

from sigma_repair_agent.evalset.model import ROOT

RUNS = ROOT / "reports" / "runs"

# 에이전트에서 이력, 검색, 횟수 하나만 바꾼 실행. 원인을 나눠 보려고 돌린 것이고, 횟수만 줄인
# 실행의 수정안은 원래 실행의 앞부분과 같다. 함께 세면 같은 수정안을 여러 번 세게 된다.
ONE_CHANGED = re.compile(r"_(nohistory|nosearch|n\d+)(_|$)")


def _criteria(path: Path) -> int:
    found = re.match(r"[a-z0-9_]+-c(\d+)[-.]", path.name)
    return int(found[1]) if found else 1


def counted_reports(criteria: Sequence[int] = (1, 2), split: str = "dev") -> list[Path]:
    """집계에 넣는 보고서들. `split`을 주지 않으면 연습용이다.

    기준만 다른 3판과 4판의 실행은 따로 고를 때만 넣는다.
    """
    paths = [p for p in sorted(RUNS.glob(f"*.{split}.json")) if _criteria(p) in criteria]
    return [p for p in paths if not ONE_CHANGED.search(re.split(r"[-.]", p.name, maxsplit=1)[0])]
