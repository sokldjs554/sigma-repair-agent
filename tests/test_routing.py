"""U4(분기 함수)가 지켜야 할 성질.

언제 다시 쓰게 하고 언제 그만둘지는 정하지 않는다. 어떻게 정하든 어겨서는 안 되는 것만 적었다.
`route`를 구현하기 전에는 xfail로 표시된다.
"""

import copy
import itertools
from collections.abc import Sequence

import pytest

from sigma_repair_agent.agent.routing import MAX_PROPOSALS, Route, Routing, route
from sigma_repair_agent.repair.proposal import Attempt, Citation, Proposal
from sigma_repair_agent.verdict import Decision, Verdict


def routed(attempts: Sequence[Attempt], limit: int = MAX_PROPOSALS) -> Routing:
    try:
        return route(attempts, limit)
    except NotImplementedError:
        pytest.xfail("U4는 사용자 과제이고 아직 구현 전이다")


def ran(verdict: Verdict, rule: str = "rule: 1") -> Attempt:
    """실행해서 판정까지 받은 수정안."""
    proposal = Proposal(rule, "이유", (Citation(1, "CommandLine", "x"),))
    return Attempt(proposal, (), Decision(verdict, (f"{verdict.value}인 이유",)))


def unreadable() -> Attempt:
    """답이 정해진 형식이 아니라서 실행하지 못한 것."""
    proposal = Proposal("", "", (), invalid="YAML로 읽히지 않는다", invalid_en="not YAML")
    return Attempt(proposal, ("출력이 정해진 형식이 아니다: YAML로 읽히지 않는다",), None)


def failed_check(rule: str = "rule: 2") -> Attempt:
    """실행 전 검사에 걸려 실행하지 못한 것."""
    proposal = Proposal(rule, "이유", (Citation(1, "CommandLine", "없는 값"),))
    return Attempt(proposal, ("근거의 값이 이벤트 1의 CommandLine에 없다",), None)


def kinds() -> list[Attempt]:
    return [
        ran(Verdict.ADOPT),
        ran(Verdict.HOLD),
        ran(Verdict.REJECT),
        unreadable(),
        failed_check(),
    ]


def histories(longest: int = 4) -> list[list[Attempt]]:
    """수정안 1~4개로 만들 수 있는 모든 경우. 룰은 서로 다르게 해 둔다."""
    found = []
    for length in range(1, longest + 1):
        for combo in itertools.product(range(5), repeat=length):
            attempts = []
            for position, which in enumerate(combo):
                attempt = kinds()[which]
                if attempt.proposal.rule:
                    proposal = Proposal(
                        f"rule: {position}",
                        attempt.proposal.diagnosis,
                        attempt.proposal.citations,
                    )
                    attempt = Attempt(proposal, attempt.problems, attempt.decision)
                attempts.append(attempt)
            found.append(attempts)
    return found


def adoptable(attempt: Attempt) -> bool:
    return attempt.decision is not None and attempt.decision.verdict is Verdict.ADOPT


def test_a_repair_judged_adoptable_is_adopted() -> None:
    assert routed([ran(Verdict.ADOPT)]).route is Route.ADOPT
    for attempts in histories(3):
        if adoptable(attempts[-1]):
            assert routed(attempts).route is Route.ADOPT


def test_nothing_is_adopted_unless_the_verdict_on_it_was_adopt() -> None:
    """채택은 방금 돌려 본 수정안의 판정이 채택일 때만 나온다. 다른 길은 없다."""
    for attempts in histories():
        for limit in (1, 2, 4, 6):
            if routed(attempts, limit).route is Route.ADOPT:
                assert adoptable(attempts[-1])


def test_retries_stop_at_the_limit() -> None:
    """상한만큼 받아 봤으면 더 받지 않는다. 채택이 아니면 보류로 끝난다."""
    for attempts in histories():
        for limit in (1, 2, 3, 4):
            routing = routed(attempts, limit)
            if len(attempts) >= limit:
                assert routing.route is not Route.RETRY
                if not adoptable(attempts[-1]):
                    assert routing.route is Route.HOLD


def test_a_rejected_repair_gets_another_try_while_tries_remain() -> None:
    """돌려 봤더니 기각이고 횟수가 남았으면 결과를 돌려주고 다시 쓰게 한다. 에이전트의 본체다."""
    assert routed([ran(Verdict.REJECT)]).route is Route.RETRY
    assert routed([ran(Verdict.REJECT)], limit=2).route is Route.RETRY
    assert routed([ran(Verdict.REJECT)], limit=1).route is Route.HOLD


def test_every_routing_says_why() -> None:
    for attempts in histories(3):
        routing = routed(attempts)
        assert isinstance(routing.reason, str) and routing.reason.strip()


def test_a_candidate_for_a_person_is_a_repair_that_was_held() -> None:
    """사람에게 보여 줄 수정안을 고른다면, 실행해서 보류 판정을 받은 것이어야 한다.

    기각은 나쁘다는 것이 측정으로 확인된 것이고, 실행하지 못한 것은 잰 것이 없다.
    """
    for attempts in histories():
        routing = routed(attempts)
        if routing.candidate is None:
            continue
        assert routing.route is Route.HOLD
        assert 0 <= routing.candidate < len(attempts)
        chosen = attempts[routing.candidate].decision
        assert chosen is not None and chosen.verdict is Verdict.HOLD


def test_the_same_input_gives_the_same_routing_and_is_left_untouched() -> None:
    for attempts in histories(3):
        before = copy.deepcopy(attempts)
        assert routed(attempts) == routed(attempts)
        assert attempts == before


def test_it_does_not_break_on_repairs_that_were_never_run() -> None:
    for attempts in ([unreadable()], [failed_check()], [unreadable()] * 4, [failed_check()] * 4):
        assert routed(attempts).route in (Route.RETRY, Route.HOLD)
    # 같은 룰을 되풀이해 내도 멈춘다.
    same = [ran(Verdict.REJECT, "rule: same")] * 4
    assert routed(same).route is Route.HOLD
