"""채점. 회차별 실행 결과를 점수표로 바꾼다.

U2: `score`는 과제 U2다. 과제 설명은 `docs/tasks/U2.md`에 있다.

점수는 사람이 쓴 룰, 다른 방식, 우리 에이전트를 같은 자로 재는 데 쓴다. 그래서 무엇을
분자로, 무엇을 분모로 삼는지가 곧 "이 프로젝트가 무엇을 잘한 것으로 치는가"다.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from math import sqrt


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


# 채점 기준
#
# 1. 수정 전 탐지율은 회차를 센다. 회차가 많은 문항이 더 큰 비중을 갖는다.
# 2. 수정 후 탐지율도 회차를 세고, 채점 로그를 전부 잡아야 인정한다. 처음부터 잡은 회차도 넣는다.
#    - 일부만 잡으면 보여 주지 않은 값까지 고쳤다고 할 수 없다.
#    - 놓친 회차만 세면, 처음에 더 잘 잡을수록 분모가 바뀌어 점수가 내려갈 수 있다.
# 3. 채점 로그가 없는 회차는 빼고 개수를 적는다. 수정용 로그는 이미 본 것이라 대신 쓰지 않는다.
# 4. 구간은 95% Wilson. 표본이 작거나 0%, 100%여도 폭이 0이 되지 않는다. 표본이 0이면 0~1이다.
#    회차를 서로 독립으로 본다. 사람이 쓴 룰에서 문항 안의 쏠림은 분산의 0.9배 안팎이었다
#    (채점 로그를 하나씩 세면 1.7~1.8배). 회귀는 잃은 것이 없어 확인하지 못했다.
# 5. 오탐은 문항마다 늘어난 건수를 더한다. 줄어든 문항으로 상쇄하지 않는다. 한 문항의 5,000건과
#    50문항의 1건씩은 합만으로 구별되지 않으므로, 늘어난 문항 수와 최댓값도 적는다.
# 6. 회귀는 (잃은 수의 합) / (회차 전에 잡던 수의 합)이다. 뒤 회차에서 다시 잡아도 센다.

_Z = 1.959964  # 95%


def _rate(hits: int, total: int) -> Rate:
    """Wilson 점수 구간."""
    if total == 0:
        return Rate(0, 0, 0.0, 1.0)
    p = hits / total
    scale = 1 + _Z**2 / total
    center = (p + _Z**2 / (2 * total)) / scale
    half = _Z * sqrt(p * (1 - p) / total + _Z**2 / (4 * total**2)) / scale
    # 0%와 100%에서 부동소수점 오차로 구간이 값을 벗어나지 않게 한다.
    return Rate(hits, total, max(0.0, min(p, center - half)), min(1.0, max(p, center + half)))


def score(outcomes: Sequence[ItemOutcome]) -> Scorecard:
    """U2. 문항들의 결과를 점수표 하나로 요약한다."""
    rounds = [r for item in outcomes for r in item.rounds]
    scored = [r for r in rounds if r.scoring_hits]
    # 고친 뒤의 룰은 마지막 회차의 것이다. 회차별 건수를 더하면 같은 오탐을 여러 번 센다.
    added = [
        max(0, item.rounds[-1].benign_hits - item.benign_hits_before)
        for item in outcomes
        if item.rounds
    ]

    notes: list[str] = []
    if unscored := len(rounds) - len(scored):
        notes.append(f"채점 로그가 없는 회차 {unscored}개는 수정 후 탐지율에서 뺐다")
    if logs := sum(len(r.scoring_hits) for r in scored):
        caught = sum(sum(r.scoring_hits) for r in scored)
        notes.append(f"채점 로그를 하나씩 세면 {logs}개 중 {caught}개를 잡았다")
    if grown := sum(n > 0 for n in added):
        notes.append(f"{len(added)}문항 중 {grown}문항에서 오탐이 늘었다(최대 {max(added)}건)")

    return Scorecard(
        first_detection=_rate(sum(r.first_hit for r in rounds), len(rounds)),
        after_fix_detection=_rate(sum(all(r.scoring_hits) for r in scored), len(scored)),
        regression=_rate(sum(r.earlier_lost for r in rounds), sum(r.earlier_total for r in rounds)),
        benign_added=sum(added),
        notes=tuple(notes),
    )
