"""채점. 회차별 실행 결과를 점수표로 바꾼다.

U2: `score`는 사용자 과제다. 과제 설명은 `docs/tasks/U2.md`에 있다.

점수는 사람이 쓴 룰, 다른 방식, 우리 에이전트를 같은 자로 재는 데 쓴다. 그래서 무엇을
분자로, 무엇을 분모로 삼는지가 곧 "이 프로젝트가 무엇을 잘한 것으로 치는가"다.
"""

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class RoundOutcome:
    """문항 하나의 한 회차에서 일어난 일."""

    kind: str  # 변형의 종류
    first_hit: bool  # 이 회차의 변형이 처음 왔을 때, 그 시점의 룰이 잡았는가(수정 전)
    adopted: bool  # 이 회차에서 수정안이 채택됐는가. 처음부터 잡았으면 False다
    scoring_hits: tuple[bool, ...]  # 회차가 끝난 뒤의 룰이 채점용 로그 하나하나를 잡았는가
    earlier_total: int  # 이 회차 전에 룰이 잡고 있던 예전 공격 로그의 수(원본 포함)
    earlier_lost: int  # 그중 이 회차가 끝난 뒤 못 잡게 된 수
    benign_hits: int  # 회차가 끝난 뒤의 룰이 정상 로그에서 걸린 건수(잰 묶음의 합)


@dataclass(frozen=True)
class ItemOutcome:
    """문항 하나에서 일어난 일. `rounds`는 진행한 순서다."""

    item_id: str
    benign_hits_before: int  # 아무것도 고치기 전의 룰이 정상 로그에서 걸린 건수
    rounds: tuple[RoundOutcome, ...]


@dataclass(frozen=True)
class Rate:
    """비율 하나와 그 불확실성. `low`와 `high`는 구간의 양 끝이다."""

    hits: int
    total: int
    low: float
    high: float

    @property
    def value(self) -> float | None:
        return self.hits / self.total if self.total else None


@dataclass(frozen=True)
class Scorecard:
    first_detection: Rate  # 수정 전 탐지율: 변형이 처음 왔을 때 잡은 비율
    after_fix_detection: Rate  # 수정 후 탐지율: 회차가 끝난 뒤 채점용 로그를 잡은 비율
    regression: Rate  # 예전 공격을 다시 놓친 비율
    benign_added: int  # 정상 로그 오탐이 얼마나 늘었는가
    notes: tuple[str, ...] = ()  # 숫자를 읽을 때 알아야 할 것(뺀 것, 셀 수 없었던 것)


def score(outcomes: Sequence[ItemOutcome]) -> Scorecard:
    """U2. 문항들의 결과를 점수표 하나로 요약한다."""
    raise NotImplementedError("U2: docs/tasks/U2.md")
