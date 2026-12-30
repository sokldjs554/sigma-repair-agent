"""판정. 사용자가 정한 `decide`에, 원래 찾던 조건을 잃은 수정의 보류를 더한다(채택 기준 4판).

`decide`(과제 U1)는 고치지 않는다. 4판에서 더한 측정값이 비어 있으면 `decide`의 판정 그대로다.
"""

from sigma_repair_agent.sigma.runner import Status
from sigma_repair_agent.verdict import Decision, Evidence, Verdict, decide


def judge(evidence: Evidence) -> Decision:
    """조건을 잃었으면 채택하지 않고 보류한다. 기각은 그대로 기각이다."""
    decision = decide(evidence)
    if not evidence.lost_words:
        return decision
    lost = tuple(
        f"원래 룰이 찾던 말을 더는 가리지 않는다. CommandLine: {word}"
        for word in evidence.lost_words
    )
    if decision.verdict is Verdict.REJECT:
        return Decision(Verdict.REJECT, decision.reasons + lost)
    # 몇 묶음에서 쟀는지는 언제나 사유의 맨 앞에 있어야 한다. 그다음에 보류의 까닭을 적는다.
    measured = sum(logs.status is Status.OK for logs in evidence.benign)
    first = 1 if 0 < measured < len(evidence.benign) else 0
    return Decision(Verdict.HOLD, decision.reasons[:first] + lost + decision.reasons[first:])
