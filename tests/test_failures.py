"""실패 시험: 일이 잘못됐을 때 에이전트가 어떻게 끝나는지.

모델만 가짜로 두고 그래프, 분기(U4), 판정(U1), 룰 실행기는 실제 것을 쓴다. 보는 것은 하나다.
확인하지 못한 것이 "통과"로 끝나지 않는가.
상황별 결과와 이유는 docs/failures.md에 있다.
"""

import dataclasses
from pathlib import Path

import pytest

from sigma_repair_agent.agent.graph import Options
from sigma_repair_agent.agent.solver import AgentSolver
from sigma_repair_agent.llm.client import LLMError
from sigma_repair_agent.repair.episode import ItemRun, RoundTrace, prepare, run_item
from sigma_repair_agent.sigma import runner
from sigma_repair_agent.sigma.runner import Status
from tests.logs_helper import event_xml, make_store, process
from tests.test_agent import (
    BROAD,
    COND,
    FIXED,
    HELP,
    IMG,
    PROFILE,
    RULE,
    Fake,
    answer,
    cli,
    knowledge,
    lookup,
    scenario,
    where,
)
from tests.test_repair import NET

COMMAND = cli('(?i)u"*s"*e"*r', '(?i)[-/\\x{2013}\\x{fe63}]"*a"*d"*d', modifier="re|all")


def run(
    tmp_path: Path,
    model: Fake,
    benign: dict[str, Path] | None = None,
    options: Options | None = None,
    checkpoints: Path | None = None,
    check_copied: bool = True,
) -> ItemRun:
    item, sigma, files, ordinary = scenario(tmp_path)
    item = dataclasses.replace(item, rounds=item.rounds[:1])
    workspace = prepare(item, sigma, files, tmp_path / "work")
    solver = AgentSolver(model, PROFILE, knowledge(), options=options, checkpoints=checkpoints)
    logs = ordinary if benign is None else benign
    return run_item(item, RULE, solver, workspace, logs, check_copied=check_copied)


def last_reasons(trace: RoundTrace) -> str:
    decision = trace.attempts[-1].decision
    assert decision is not None
    return "\n".join(decision.reasons)


def not_adopted(result: ItemRun) -> RoundTrace:
    (trace,) = result.rounds
    assert not trace.outcome.adopted and result.final_rule == RULE
    assert trace.ending.startswith("hold")
    return trace


# --- 너무 넓은 룰 -----------------------------------------------------------------------------


def test_a_rule_that_is_too_broad_never_replaces_the_rule(tmp_path: Path) -> None:
    programs = [process(f"C:\\x\\p{i}.exe", "x", i, OriginalFileName="p.exe") for i in range(1, 12)]
    noisy = make_store(tmp_path, programs, name="noisy")
    trace = not_adopted(run(tmp_path, Fake(*[BROAD] * 4), {"noisy": noisy}))
    assert {a.decision.verdict.value for a in trace.attempts if a.decision} == {"reject"}
    assert "11건 걸렸다" in last_reasons(trace)
    assert trace.outcome.benign_hits == 0


# --- 로그에 없는 필드 -------------------------------------------------------------------------


def test_a_condition_on_a_field_the_logs_lack_does_not_pass(tmp_path: Path) -> None:
    also = "  selection_d:\n    'Description|contains': 'Net Command'\n"
    trace = not_adopted(run(tmp_path, Fake(*[answer(IMG + COMMAND + also + HELP + COND)] * 4)))
    assert "여전히 잡지 못한다" in last_reasons(trace)


def test_an_alternative_that_could_not_be_checked_is_held(tmp_path: Path) -> None:
    """다른 조건 덕분에 공격은 잡지만, 더한 값 하나는 로그에 필드가 없어 확인하지 못했다."""
    image = (
        "  selection_img:\n    - 'Image|endswith': '\\net.exe'\n"
        "    - 'Description|contains': 'Net Command'\n"
    )
    trace = not_adopted(run(tmp_path, Fake(*[answer(image + COMMAND + HELP + COND)] * 4)))
    assert "옮겨 적은 값인지 확인하지 못했다. Description|contains" in last_reasons(trace)


def test_zero_hits_on_logs_that_lack_the_field_is_not_a_measurement(tmp_path: Path) -> None:
    """정상 로그에 같은 행위가 있는데, 룰이 보는 필드가 기록되지 않아 0건이 나온다."""
    poor = make_store(tmp_path, [process(NET, "net user x /add", 1)], name="poor")
    by_name = answer(
        "  selection_img:\n    'OriginalFileName': 'net.exe'\n" + COMMAND + HELP + COND
    )
    trace = not_adopted(run(tmp_path, Fake(*[by_name] * 4), {"poor": poor}))
    assert "오탐을 잰 정상 로그가 하나도 없다" in last_reasons(trace)


def test_hits_on_logs_that_lack_a_field_still_count_against_the_repair(tmp_path: Path) -> None:
    """필드 하나가 없어도 다른 조건으로 이미 더 걸렸다면, 그것은 측정된 오탐이다."""
    poor = make_store(tmp_path, [process("C:\\x\\calc.exe", "calc", 1)], name="poor")
    either = answer(
        "  sel:\n    - 'Image|endswith': '.exe'\n    - 'OriginalFileName': 'net.exe'\n"
        "  condition: sel"
    )
    trace = not_adopted(run(tmp_path, Fake(*[either] * 4), {"poor": poor}))
    assert "늘어난 1건을 사람이 봐야 한다" in last_reasons(trace)


def test_an_exclusion_that_no_log_exercised_is_held(tmp_path: Path) -> None:
    exclusion = "  filter_main_x:\n    'Description|contains': 'Net Command'\n"
    model = Fake(*[answer(IMG + COMMAND + HELP + exclusion + COND)] * 4)
    trace = not_adopted(run(tmp_path, model))
    assert "filter_main_x / Description|contains: Net Command" in last_reasons(trace)
    told = model.requests[1].messages[-1].content
    assert "Exclusions you added: `filter_main_x / Description|contains: Net Command`" in told
    assert "Values you added" not in told


def test_an_exclusion_that_matches_ordinary_activity_does_not_block(tmp_path: Path) -> None:
    exclusion = "  filter_main_x:\n    'CommandLine|contains': 'net view'\n"
    model = Fake(answer(IMG + COMMAND + HELP + exclusion + COND))
    assert run(tmp_path, model).rounds[0].outcome.adopted


# --- 검증할 로그가 부족할 때 ------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["none", "no_process_events"])
def test_without_ordinary_logs_to_measure_on_a_good_repair_is_held(
    tmp_path: Path, kind: str
) -> None:
    network = make_store(tmp_path, [event_xml(3, {"Image": NET})], name="network")
    benign = {} if kind == "none" else {"network": network}
    trace = not_adopted(run(tmp_path, Fake(*[FIXED] * 4), benign))
    assert "오탐을 잰 정상 로그가 하나도 없다" in last_reasons(trace)


def test_when_only_some_logs_could_be_measured_the_decision_says_so_first(tmp_path: Path) -> None:
    network = make_store(tmp_path, [event_xml(3, {"Image": NET})], name="network")
    calc = process("C:\\x\\calc.exe", "calc", 1, OriginalFileName="CALC.EXE")
    usual = make_store(tmp_path, [calc], name="usual")
    (trace,) = run(tmp_path, Fake(FIXED), {"network": network, "usual": usual}).rounds
    assert trace.outcome.adopted
    assert last_reasons(trace).startswith("정상 로그 2묶음 중 1묶음에서만 오탐을 쟀다")


# --- 진단과 수정의 불일치 ---------------------------------------------------------------------


def test_a_right_diagnosis_does_not_save_a_repair_that_does_not_work(tmp_path: Path) -> None:
    """진단은 맞게 쓰고 조건은 고치지 않은 답. 판정은 진단의 글을 보지 않는다."""
    says_only = answer(IMG.replace("net.exe", "net1.exe") + cli("user", "/add") + HELP + COND)
    trace = not_adopted(run(tmp_path, Fake(*[says_only] * 4)))
    assert "option character" in trace.attempts[-1].proposal.diagnosis
    assert "여전히 잡지 못한다" in last_reasons(trace)


def test_a_wrong_diagnosis_is_not_detected(tmp_path: Path) -> None:
    """막지 못하는 것을 적어 둔다: 수정이 통하면 진단이 틀려도 채택되고 이력에 남는다."""
    wrong = FIXED.replace("The option character was replaced.", "The program was renamed.")
    (trace,) = run(tmp_path, Fake(wrong)).rounds
    assert trace.outcome.adopted
    assert trace.attempts[-1].proposal.diagnosis == "The program was renamed."


# --- 도구와 실행의 실패 -----------------------------------------------------------------------


def test_a_failed_lookup_is_reported_and_does_not_count_as_a_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise OSError("disk")

    monkeypatch.setattr("sigma_repair_agent.tools.search_events.reading", broken)
    ask = lookup("search_events", logset="synthetic", where=where("net"))
    model = Fake(ask, BROAD, BROAD, BROAD, BROAD)
    trace = not_adopted(run(tmp_path, model, options=Options(lookups=True)))
    assert [e["ok"] for e in trace.log if e["step"] == "lookup"] == [False]
    assert '"error": "failed: ' in model.requests[1].messages[-1].content


def test_a_check_that_does_not_finish_is_held_not_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """정상 로그에서 시간이 초과되면 오탐이 0건인 것이 아니라 재지 못한 것이다."""
    real = runner.run_rule

    def slow(rule: str, store: Path, **kwargs: float) -> runner.RunResult:
        result = real(rule, store, **kwargs)
        if store.name == "benign.sqlite" and rule != RULE:
            return dataclasses.replace(result, status=Status.ERROR, reason="timed out", matches=())
        return result

    monkeypatch.setattr("sigma_repair_agent.repair.episode.run_rule", slow)
    trace = not_adopted(run(tmp_path, Fake(*[FIXED] * 4)))
    assert "실행 중 실패해 오탐을 재지 못했다" in last_reasons(trace)


def test_when_the_model_or_a_log_store_is_gone_the_run_stops(tmp_path: Path) -> None:
    """조용히 건너뛰지 않는다. 오류로 끝나고 결과가 나오지 않는다."""
    with pytest.raises(LLMError):
        run(tmp_path / "model", Fake(LLMError("서버가 답하지 않는다")))
    with pytest.raises(Exception, match="unable to open database file"):
        run(tmp_path / "store", Fake(FIXED), {"gone": tmp_path / "gone.sqlite"})


# --- 같은 요청이 또 올 때 ---------------------------------------------------------------------


def test_the_same_round_asked_again_is_answered_from_the_saved_state(tmp_path: Path) -> None:
    saved = tmp_path / "graph.sqlite"
    first = run(tmp_path / "a", Fake(FIXED), checkpoints=saved)
    model = Fake()  # 물으면 줄 답이 없다
    again = run(tmp_path / "b", model, checkpoints=saved)
    assert again.outcome == first.outcome and model.requests == []


def test_when_the_ordinary_logs_change_the_saved_verdict_is_not_reused(tmp_path: Path) -> None:
    saved = tmp_path / "graph.sqlite"
    assert run(tmp_path / "a", Fake(FIXED), checkpoints=saved).rounds[0].outcome.adopted
    # 같은 이름의 정상 로그가 새로 왔고, 거기서는 이 수정안이 걸린다.
    new = make_store(tmp_path, [process(NET, "net user x \u2013add", 1)], name="new")
    model = Fake(*[FIXED] * 4)
    trace = not_adopted(run(tmp_path / "b", model, {"synthetic": new}, checkpoints=saved))
    assert len(model.requests) == 4 and "늘어난 1건을 사람이 봐야 한다" in last_reasons(trace)


def test_when_a_check_is_turned_on_the_saved_verdict_is_not_reused(tmp_path: Path) -> None:
    saved = tmp_path / "graph.sqlite"
    copies = answer(IMG + cli("/add", "\ufe63add", modifier="contains") + HELP + COND)
    before = run(tmp_path / "a", Fake(copies), checkpoints=saved, check_copied=False)
    assert before.rounds[0].outcome.adopted
    trace = not_adopted(run(tmp_path / "b", Fake(*[copies] * 4), checkpoints=saved))
    assert "놓친 이벤트에서 옮겨 적은 값이다" in last_reasons(trace)
