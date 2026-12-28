"""수정안 하나를 검사하고 돌려 본 뒤, 회차를 어디로 보낼지 정한다.

`decide`(U1)는 수정안 하나가 좋은지를 정한다. 여기서는 그 다음을 정한다: 이 수정안으로 룰을
바꾸고 끝낼지, 결과를 모델에 돌려주고 다시 쓰게 할지, 룰을 그대로 두고 끝낼지.

`route`는 사용자 과제 U4다. 과제 설명은 docs/tasks/U4.md에 있다.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from sigma_repair_agent.repair.proposal import Attempt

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


def route(attempts: Sequence[Attempt], limit: int = MAX_PROPOSALS) -> Routing:
    """[과제 U4] 이번 회차에서 지금까지 낸 수정안들을 받아, 다음에 갈 곳을 돌려준다.

    `attempts`의 마지막이 방금 검사하고 돌려 본 수정안이다. `limit`은 한 회차에서 받아 볼
    수정안의 상한이다.
    """
    raise NotImplementedError("U4는 사용자 과제다. docs/tasks/U4.md를 본다")
