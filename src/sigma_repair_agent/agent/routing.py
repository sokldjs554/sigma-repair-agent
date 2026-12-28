"""수정안 하나를 검사하고 돌려 본 뒤, 회차를 어디로 보낼지 정한다.

`decide`(U1)는 수정안 하나가 좋은지를 정한다. 여기서는 그 다음을 정한다: 이 수정안으로 룰을
바꾸고 끝낼지, 결과를 모델에 돌려주고 다시 쓰게 할지, 룰을 그대로 두고 끝낼지.

`route`는 과제 U4다. 과제 설명은 docs/tasks/U4.md에 있다.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from sigma_repair_agent.repair.proposal import Attempt
from sigma_repair_agent.verdict import Verdict

# 한 회차에서 모델에 받아 볼 수정안의 수(처음 한 번 + 다시 쓰기). 사용자와 정한 값이다.
# 5단계에서 1~4를 견준다.
MAX_PROPOSALS = 4


class Route(StrEnum):
    ADOPT = "adopt"  # 채택: 방금 낸 수정안으로 룰을 바꾸고 회차를 끝낸다
    RETRY = "retry"  # 재시도: 결과를 모델에 돌려주고 수정안을 다시 받는다
    HOLD = "hold"  # 보류: 룰을 바꾸지 않고 회차를 끝낸다. 사람이 본다


@dataclass(frozen=True)
class Routing:
    route: Route
    # 사람이 읽을 사유. 무엇 때문에 이쪽으로 보냈는지 적는다.
    reason: str
    # 보류로 끝낼 때 사람에게 보여 줄 수정안이 있으면 그 번호(`attempts`에서의 순서, 0부터).
    candidate: int | None = None


# 분기 기준
# - 판정이 채택이면 채택, 아니면 상한까지 다시 쓰게 한다. 보류 판정도 더 좁게 쓰면 채택될 수 있다.
# - 실행하지 못한 답과 같은 룰을 또 낸 답도 한 번으로 세고, 일찍 멈추지 않는다. 일찍 멈출지는
#   5단계에서 4번까지 돌린 기록을 보고 정한다. 먼저 끊으면 그 뒤를 알 수 없다.
# - 보류로 끝나면 보류 판정 중 가장 나중 것을 보여 준다. 정상 로그 건수는 사유의 글에만 있어
#   건수로는 고르지 않는다.
def route(attempts: Sequence[Attempt], limit: int = MAX_PROPOSALS) -> Routing:
    """[과제 U4] 이번 회차에서 지금까지 낸 수정안들을 받아, 다음에 갈 곳을 돌려준다.

    `attempts`의 마지막이 방금 검사하고 돌려 본 수정안이다. `limit`은 한 회차에서 받아 볼
    수정안의 상한이다.
    """
    last = attempts[-1]
    if last.decision is None:
        why = "실행하지 못함: " + " / ".join(last.problems[:2])
    elif last.decision.verdict is Verdict.ADOPT:
        return Routing(Route.ADOPT, "판정이 채택이다")
    else:
        label = "보류" if last.decision.verdict is Verdict.HOLD else "기각"
        # 사유가 둘인 것은, 맨 앞이 측정 범위 안내일 수 있어서다.
        why = f"{label} 판정: " + " / ".join(last.decision.reasons[:2])

    if len(attempts) < limit:
        return Routing(Route.RETRY, f"{len(attempts)}/{limit}번째, {why}")

    held = [
        index
        for index, attempt in enumerate(attempts)
        if attempt.decision is not None and attempt.decision.verdict is Verdict.HOLD
    ]
    reason = f"상한 {limit}번에 닿았다. 마지막은 {why}"
    if held:
        reason = f"{held[-1] + 1}번째 수정안을 사람이 볼 것. {reason}"
    return Routing(Route.HOLD, reason, held[-1] if held else None)
