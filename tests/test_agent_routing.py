"""실제 분기 함수(U4, 사용자가 구현)로 그래프 전체를 돈다.

`tests/test_agent.py`는 정해 둔 순서대로 답하는 가짜 분기로 그래프의 길을 하나씩 지난다. 여기서는
모델만 가짜로 두고 분기는 실제 `route`를 쓴다. 그래서 여기 적힌 기대는 사용자가 정한 기준을
따른다: 채택 판정이 아니면 상한까지 다시 쓰게 하고(보류 판정과 실행하지 못한 답도 한 번으로
센다), 상한에 닿으면 보류로 끝내며, 그때 보류 판정을 받은 수정안 가운데 가장 나중 것을 사람에게
보여 준다. 그 기준을 바꾸면 이 파일의 기대도 함께 바꿔야 한다.
"""

import dataclasses
import json
from pathlib import Path

import pytest

from sigma_repair_agent.agent import feedback as fb
from sigma_repair_agent.agent.graph import Options
from sigma_repair_agent.agent.routing import MAX_PROPOSALS, route
from sigma_repair_agent.agent.solver import AgentSolver, AwaitingApproval
from sigma_repair_agent.repair.episode import ItemRun, RoundTrace, prepare, run_item
from tests.test_agent import (
    BAD_CITE,
    BROAD,
    FIXED,
    LOSES,
    PROFILE,
    RULE,
    STILL,
    Fake,
    knowledge,
    lookup,
    scenario,
    where,
)


def run(tmp_path: Path, model: Fake, options: Options | None = None, rounds: int = 1) -> ItemRun:
    item, sigma, files, benign = scenario(tmp_path)
    item = dataclasses.replace(item, rounds=item.rounds[:rounds])
    workspace = prepare(item, sigma, files, tmp_path / "work")
    solver = AgentSolver(model, PROFILE, knowledge(), options=options, route=route)
    return run_item(item, RULE, solver, workspace, benign)


def steps(trace: RoundTrace) -> list[str]:
    return [e["step"] for e in trace.log]


def routes(trace: RoundTrace) -> list[dict]:  # type: ignore[type-arg]
    return [e for e in trace.log if e["step"] == "route"]


def verdicts(trace: RoundTrace) -> list[str | None]:
    return [a.decision.verdict.value if a.decision else None for a in trace.attempts]


def test_a_good_first_answer_is_adopted_without_asking_again(tmp_path: Path) -> None:
    model = Fake(FIXED, FIXED)
    (trace,) = run(tmp_path, model).rounds
    assert trace.outcome.adopted and trace.outcome.scoring_hits == (True,)
    assert len(model.requests) == 1
    assert steps(trace) == ["intake", "ask", "check", "execute", "route", "adopt"]


def test_a_rejected_answer_is_sent_back_and_the_next_one_is_adopted(tmp_path: Path) -> None:
    model = Fake(STILL, FIXED)
    result = run(tmp_path, model)
    (trace,) = result.rounds
    assert verdicts(trace) == ["reject", "adopt"] and trace.outcome.adopted
    assert result.final_rule != RULE
    assert [r["route"] for r in routes(trace)] == ["retry", "adopt"]
    assert routes(trace)[0]["reason"].startswith("1/4번째, 기각 판정")
    assert "Missed events: still not detected." in model.requests[1].messages[-1].content


def test_answers_that_could_not_be_run_use_up_the_budget_too(tmp_path: Path) -> None:
    model = Fake("no yaml here", BAD_CITE, FIXED)
    (trace,) = run(tmp_path, model).rounds
    assert verdicts(trace) == [None, None, "adopt"] and trace.outcome.adopted
    first, second = routes(trace)[:2]
    assert first["reason"].startswith("1/4번째, 실행하지 못함")
    assert second["reason"].startswith("2/4번째, 실행하지 못함")
    # 넷 다 실행하지 못해도 네 번에서 끝난다. 룰은 그대로다.
    model = Fake("no yaml here", BAD_CITE, "still not yaml", BAD_CITE, FIXED)
    result = run(tmp_path / "all", model)
    (trace,) = result.rounds
    assert len(model.requests) == MAX_PROPOSALS and steps(trace).count("execute") == 0
    assert result.final_rule == RULE and trace.ending.startswith("hold: 상한 4번에 닿았다")
    assert "candidate" not in routes(trace)[-1]


def test_the_same_wrong_answer_four_times_ends_in_hold(tmp_path: Path) -> None:
    """작은 모델이 실제로 이렇게 했다. 같은 답을 또 내도 한 번으로 세고, 네 번에서 멈춘다."""
    model = Fake(STILL, STILL, STILL, STILL, FIXED)
    result = run(tmp_path, model)
    (trace,) = result.rounds
    assert len(model.requests) == MAX_PROPOSALS  # 다섯째 답(맞는 답)은 묻지 않았다
    assert verdicts(trace) == ["reject"] * 4
    assert not trace.outcome.adopted and result.final_rule == RULE
    assert [r["route"] for r in routes(trace)] == ["retry", "retry", "retry", "hold"]
    assert steps(trace)[-2:] == ["route", "hold"]
    assert trace.outcome.scoring_hits == (False,)  # 고치지 못했으니 채점 로그도 못 잡는다


def test_a_repair_that_hits_ordinary_activity_is_narrowed_before_giving_up(tmp_path: Path) -> None:
    """보류 판정에서 바로 멈추지 않고 다시 쓰게 한다. 더 좁게 쓴 것이 채택된다."""
    model = Fake(BROAD, FIXED)
    (trace,) = run(tmp_path, model).rounds
    assert verdicts(trace) == ["hold", "adopt"] and trace.outcome.adopted
    assert routes(trace)[0]["reason"].startswith("1/4번째, 보류 판정")
    told = model.requests[1].messages[-1].content
    assert "Ordinary activity: the detection matches events" in told


def test_at_the_limit_the_latest_held_repair_is_shown_to_a_person(tmp_path: Path) -> None:
    model = Fake(BROAD, STILL, BROAD, LOSES)
    result = run(tmp_path, model)
    (trace,) = result.rounds
    assert verdicts(trace) == ["hold", "reject", "hold", "reject"]
    last = routes(trace)[-1]
    assert last["route"] == "hold" and last["candidate"] == 2
    assert trace.ending.startswith("hold: 3번째 수정안을 사람이 볼 것. 상한 4번에 닿았다")
    # 보여 주기만 한다. 룰은 바뀌지 않는다.
    assert result.final_rule == RULE and not trace.outcome.adopted


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_a_smaller_limit_stops_sooner(tmp_path: Path, limit: int) -> None:
    model = Fake(STILL, STILL, STILL, STILL)
    result = run(tmp_path, model, Options(limit=limit))
    (trace,) = result.rounds
    assert len(model.requests) == len(trace.attempts) == limit
    assert trace.ending.startswith(f"hold: 상한 {limit}번에 닿았다") and result.final_rule == RULE


def test_asking_again_without_the_results_takes_the_same_path(tmp_path: Path) -> None:
    """결과를 알려 주지 않는 비교 대상도 같은 분기 함수로 같은 횟수를 돈다."""
    blind = Options(feedback=fb.Level.NONE)
    model = Fake(STILL, FIXED)
    (trace,) = run(tmp_path, model, blind).rounds
    assert trace.outcome.adopted and model.requests[1].messages[-1].content == fb.BLIND
    model = Fake(STILL, STILL, STILL, STILL, FIXED)
    (trace,) = run(tmp_path / "four", model, blind).rounds
    assert len(model.requests) == MAX_PROPOSALS and trace.ending.startswith("hold")


def test_lookups_do_not_count_as_proposals(tmp_path: Path) -> None:
    model = Fake(
        lookup("search_events", logset="attack", where=where("evil")),
        STILL,
        lookup("search_events", logset="synthetic", where=where("net")),
        STILL,
        STILL,
        STILL,
        FIXED,
    )
    (trace,) = run(tmp_path, model, Options(lookups=True)).rounds
    assert len(trace.attempts) == MAX_PROPOSALS and len(model.requests) == 6
    assert steps(trace).count("lookup") == 2 and trace.ending.startswith("hold")


def test_the_model_can_count_field_values_before_it_answers(tmp_path: Path) -> None:
    """사용자가 구현한 두 가지(U4 `route`, U5 `field_values`)로 한 회차를 끝까지 돈다."""
    model = Fake(
        lookup("field_values", logset="synthetic", field="CommandLine", contains="NET", limit=2),
        lookup("field_values", logset="synthetic", field="User"),
        FIXED,
    )
    (trace,) = run(tmp_path, model, Options(lookups=True)).rounds
    assert trace.outcome.adopted
    assert [(e["tool"], e["ok"]) for e in trace.log if e["step"] == "lookup"] == [
        ("field_values", True),
        ("field_values", False),
    ]
    told = [json.loads(m.content) for m in model.requests[-1].messages if m.role == "tool"]
    assert told[0]["events"] == sum(v["count"] for v in told[0]["values"]) > 0
    assert all("net" in v["value"].lower() for v in told[0]["values"])
    # 계정 이름은 도구로도 읽을 수 없다.
    assert told[1]["error"].startswith("not_allowed")


def test_a_round_that_was_not_fixed_does_not_stop_the_next_round(tmp_path: Path) -> None:
    """첫 회차를 고치지 못하고 보류로 끝나도, 다음 회차는 원래 룰로 이어서 돈다."""
    model = Fake(STILL, STILL, STILL, STILL, FIXED, FIXED, FIXED, FIXED)
    result = run(tmp_path, model, rounds=2)
    first, second = result.rounds
    assert first.ending.startswith("hold") and not first.outcome.adopted
    # 둘째 회차는 고치지 않은 원래 룰로 시작하고, 그 회차의 수정안을 따로 네 번까지 받는다.
    assert second.outcome.first_hit or 1 <= len(second.attempts) <= MAX_PROPOSALS
    assert len(model.requests) <= 2 * MAX_PROPOSALS


def test_with_approval_on_the_real_route_still_waits_for_a_person(tmp_path: Path) -> None:
    item, sigma, files, benign = scenario(tmp_path)
    item = dataclasses.replace(item, rounds=item.rounds[:1])
    workspace = prepare(item, sigma, files, tmp_path / "work")
    solver = AgentSolver(
        Fake(STILL, FIXED), PROFILE, knowledge(), options=Options(approval=True), route=route
    )
    with pytest.raises(AwaitingApproval) as waiting:
        run_item(item, RULE, solver, workspace, benign)
    assert waiting.value.question["reasons"]
