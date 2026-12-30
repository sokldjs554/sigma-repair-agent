"""에이전트의 그래프: 모든 길을 한 번 이상 지나 보고, 돌려주는 글에 무엇이 들어가는지 본다.

분기 함수(U4)는 사용자 과제라서, 여기서는 정해 둔 순서대로 답하는 가짜 분기를 쓴다. 그래프의
배선을 보는 테스트이고, 분기의 기준을 보는 테스트는 `test_routing.py`에 있다.
"""

import dataclasses
import json
from collections.abc import Sequence
from pathlib import Path

import pytest
from langgraph.errors import GraphRecursionError

from sigma_repair_agent.agent import feedback as fb
from sigma_repair_agent.agent import graph
from sigma_repair_agent.agent.graph import MAX_LOOKUPS, Options
from sigma_repair_agent.agent.probe import breakdowns, render
from sigma_repair_agent.agent.routing import Route, Routing
from sigma_repair_agent.agent.solver import AgentSolver, AwaitingApproval
from sigma_repair_agent.llm.client import (
    MissingResponse,
    Recorded,
    Request,
    Response,
    ToolCall,
    load_responses,
)
from sigma_repair_agent.repair.episode import ItemRun, prepare, run_item
from sigma_repair_agent.repair.plain_rag import PlainRagFixer
from sigma_repair_agent.repair.proposal import Attempt
from sigma_repair_agent.sigma.runner import run_rule
from sigma_repair_agent.verdict import ValueCheck
from tests.logs_helper import make_store, process
from tests.test_plain_rag import PROFILE, knowledge
from tests.test_repair import NET, RULE, scenario

IMG = "  selection_img:\n    'Image|endswith': '\\net.exe'\n"
HELP = "  filter_main_help:\n    'CommandLine|contains': '/help'\n"
COND = "  condition: all of selection_* and not 1 of filter_main_*"


def answer(detection: str, value: str = "add") -> str:
    return (
        "```yaml\ndiagnosis: 'The option character was replaced.'\ncitations:\n"
        f"  - record_id: 1\n    field: 'CommandLine'\n    value: '{value}'\n"
        f"detection:\n{detection}\n```\n"
    )


def cli(*values: str, modifier: str = "contains|all") -> str:
    lines = "".join(f"      - '{v}'\n" for v in values)
    return f"  selection_cli:\n    'CommandLine|{modifier}':\n{lines}"


# 옵션 문자가 바뀐 것과 따옴표가 끼어든 것을 모두 받는다.
FIXED = answer(
    IMG
    + cli('(?i)u"*s"*e"*r', '(?i)[-/\\x{2013}\\x{fe63}]"*a"*d"*d', modifier="re|all")
    + HELP
    + COND
)
# 고쳤지만 놓친 로그를 여전히 못 잡는다(프로그램 이름을 하나 더했는데, 바뀐 것은 옵션 문자다).
MORE_IMAGES = "  selection_img:\n    'Image|endswith':\n      - '\\net.exe'\n      - '\\net1.exe'\n"
STILL = answer(MORE_IMAGES + cli("user", "/add") + HELP + COND)
# 놓친 로그는 잡지만 예전에 잡던 원본을 놓친다.
LOSES = answer(IMG + cli("user", "\ufe63add") + HELP + COND)
# 모든 프로세스를 잡는다. 정상 로그가 걸린다.
BROAD = answer("  sel:\n    'Image|endswith': '.exe'\n  condition: sel")
BAD_CITE = FIXED.replace("value: 'add'", "value: 'mimikatz'")


class Fake:
    """정해 둔 답을 차례로 돌려주는 가짜 모델. 받은 요청을 적어 둔다."""

    def __init__(self, *answers: str | Response | Exception) -> None:
        self.answers, self.requests = list(answers), []  # type: ignore[var-annotated]

    def complete(self, request: Request) -> Response:
        self.requests.append(request)
        reply = self.answers.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, Response) else Response(reply, 1.5, 100, 50, "served")


def scripted(*routes: str):  # type: ignore[no-untyped-def]
    """정해 둔 순서대로 답하는 가짜 분기. 무엇을 받았는지 적어 둔다."""
    left, seen = list(routes), []

    def route(attempts: Sequence[Attempt], limit: int) -> Routing:
        seen.append((tuple(attempts), limit))
        return Routing(Route(left.pop(0)), "정해 둔 순서")

    route.seen = seen  # type: ignore[attr-defined]
    return route


def run(  # type: ignore[no-untyped-def]
    tmp_path: Path,
    model,
    route,
    options: Options | None = None,
    rounds: int = 1,
    check_copied: bool = False,
    check_conditions: bool = False,
    **kwargs,
) -> ItemRun:
    item, sigma, files, benign = scenario(tmp_path)
    item = dataclasses.replace(item, rounds=item.rounds[:rounds])
    workspace = prepare(item, sigma, files, tmp_path / "work")
    solver = AgentSolver(model, PROFILE, knowledge(), options=options, route=route, **kwargs)
    checks = {"check_copied": check_copied, "check_conditions": check_conditions}
    return run_item(item, RULE, solver, workspace, benign, **checks)


# --- 그래프의 길 ------------------------------------------------------------------------------


def test_a_repair_that_passes_is_adopted_after_one_question(tmp_path: Path) -> None:
    model, route = Fake(FIXED), scripted("adopt")
    result = run(tmp_path, model, route)
    (trace,) = result.rounds
    assert trace.outcome.adopted and trace.outcome.scoring_hits == (True,)
    assert trace.ending.startswith("adopt") and len(model.requests) == 1
    assert [e["step"] for e in trace.log] == ["intake", "ask", "check", "execute", "route", "adopt"]
    # 분기 함수는 방금 돌려 본 수정안과 그 판정을 받는다.
    ((attempts, limit),) = route.seen
    assert attempts[-1].decision.verdict.value == "adopt" and limit == 4


def test_the_first_question_is_the_one_plain_rag_asks(tmp_path: Path) -> None:
    """에이전트의 첫 질문은 일반 RAG의 질문과 글자 하나까지 같다. 차이는 그 뒤에서만 난다."""
    model = Fake(FIXED)
    run(tmp_path, model, scripted("adopt"))
    plain = Fake(FIXED)
    item, sigma, files, benign = scenario(tmp_path / "plain")
    item = dataclasses.replace(item, rounds=item.rounds[:1])
    workspace = prepare(item, sigma, files, tmp_path / "plain" / "work")
    run_item(item, RULE, PlainRagFixer(plain, PROFILE, knowledge()), workspace, benign)
    assert model.requests[0].key() == plain.requests[0].key()


def test_a_failed_repair_is_run_and_the_result_goes_back_to_the_model(tmp_path: Path) -> None:
    model = Fake(STILL, FIXED)
    result = run(tmp_path, model, scripted("retry", "adopt"))
    (trace,) = result.rounds
    assert [a.decision.verdict.value for a in trace.attempts] == ["reject", "adopt"]  # type: ignore[union-attr]
    assert trace.outcome.adopted
    steps = [e["step"] for e in trace.log]
    assert steps == [
        "intake", "ask", "check", "execute", "route", "feedback",
        "ask", "check", "execute", "route", "adopt",
    ]  # fmt: skip

    first, second = model.requests
    system, question, last_answer, told = second.messages
    assert (system, question) == first.messages  # 처음 질문은 그대로 다시 간다
    assert last_answer.role == "assistant" and last_answer.content == STILL
    assert told.role == "user"
    assert "Missed events: still not detected." in told.content
    assert "Events the rule detected before: all still detected." in told.content
    # 조건의 부분별 결과: 어느 묶음이 맞지 않았는지 보인다.
    assert "- selection_img: match" in told.content
    assert "- selection_cli: no match" in told.content
    assert "- condition `all of selection_* and not 1 of filter_main_*`: no match" in told.content
    assert told.content.rstrip().endswith(fb.AGAIN)


def test_the_feedback_never_names_the_kind_of_variant_or_a_log(tmp_path: Path) -> None:
    model = Fake(STILL, LOSES, BROAD, FIXED)
    run(tmp_path, model, scripted("retry", "retry", "retry", "adopt"))
    sent = "\n".join(m.content for r in model.requests[1:] for m in r.messages[2:])
    for word in ("option_char", "quote_insert", "변형", "원본", "scoring", "hidden", "채점"):
        assert word not in sent
    # 예전에 잡던 공격을 놓친 것과 정상 로그가 걸린 것은 숫자와 이벤트로 알린다.
    told = [r.messages[-1].content for r in model.requests[1:]]
    assert "no longer detected: record_id 1 (Image: " in told[1]
    assert "net user evil /add" in told[1]
    assert "the earlier event that is no longer detected" in told[1]
    assert "Ordinary activity: the detection matches events" in told[2]
    assert "(synthetic: 2)" in told[2]
    # 그 앞의 답은 한 줄씩으로 줄어서 간다. 대화가 길어지지 않는다.
    assert "- Answer 1: run: Missed events: still not detected." in told[1]
    assert all(len(r.messages) == 4 for r in model.requests[1:])


# 놓친 이벤트의 글자(다른 옵션 문자)를 그대로 더해서 잡는다.
COPIES = answer(IMG + cli("/add", "\ufe63add", modifier="contains") + HELP + COND)


def test_a_value_copied_from_the_missed_event_is_named_to_the_model(tmp_path: Path) -> None:
    model = Fake(COPIES, FIXED)
    result = run(tmp_path, model, scripted("retry", "adopt"), check_copied=True)
    (trace,) = result.rounds
    assert [a.decision.verdict.value for a in trace.attempts] == ["hold", "adopt"]  # type: ignore[union-attr]
    told = model.requests[1].messages[-1].content
    assert "Values you added: `CommandLine|contains: \ufe63add`: found in the missed events" in told
    assert "/add`" not in told.split("Values you added:")[1].split("\n")[0].replace(
        "\ufe63add`", ""
    )


def test_without_the_check_the_same_answer_is_adopted_and_nothing_is_said(tmp_path: Path) -> None:
    model = Fake(COPIES)
    assert run(tmp_path, model, scripted("adopt")).rounds[0].outcome.adopted


def test_blind_retry_is_not_told_about_copied_values(tmp_path: Path) -> None:
    model = Fake(COPIES, FIXED)
    blind = Options(feedback=fb.Level.NONE)
    run(tmp_path, model, scripted("retry", "adopt"), blind, check_copied=True)
    assert model.requests[1].messages[-1].content == fb.BLIND


def test_many_long_values_are_cut_and_counted() -> None:
    values = [ValueCheck("CommandLine|contains", "x" * 5000, copied=True)] * 10
    (line,) = fb.value_lines(values)
    assert len(line) < 1700 and "and 6 more" in line
    (unknown,) = fb.value_lines([ValueCheck("", "y", copied=None)])
    assert "`y`" in unknown and "could not be evaluated" in unknown
    assert fb.value_lines([ValueCheck("Image", "z", copied=False)]) == []
    seen = ValueCheck("CommandLine|re", '/d"?elete', copied=True, seen_places_only=True)
    (line,) = fb.value_lines([seen])
    assert '`CommandLine|re: /d"?elete`' in line and "only in the places" in line
    assert "found in the missed events" not in line


def test_a_repair_that_fails_a_check_is_not_run_and_the_reason_goes_back(tmp_path: Path) -> None:
    model = Fake("no yaml here", BAD_CITE, FIXED)
    result = run(tmp_path, model, scripted("retry", "retry", "adopt"))
    (trace,) = result.rounds
    unreadable, bad_cite, good = trace.attempts
    assert unreadable.decision is None and "형식" in unreadable.problems[0]
    assert bad_cite.decision is None and "근거의 값" in bad_cite.problems[0]
    assert good.decision is not None and trace.outcome.adopted
    assert [e["step"] for e in trace.log].count("execute") == 1  # 검사에 걸린 둘은 돌리지 않았다
    after_unreadable = model.requests[1].messages[-1].content
    assert "failed a check, so its detection was not run" in after_unreadable
    assert "not in the required format" in after_unreadable
    after_cite = model.requests[2].messages[-1].content
    assert "the cited value does not occur in field CommandLine of missed event 1" in after_cite


def test_hold_leaves_the_rule_as_it_was(tmp_path: Path) -> None:
    model = Fake(BROAD)
    result = run(tmp_path, model, scripted("hold"))
    (trace,) = result.rounds
    assert result.final_rule == RULE and not trace.outcome.adopted
    assert trace.ending.startswith("hold") and trace.attempts[0].decision.verdict.value == "hold"  # type: ignore[union-attr]
    assert len(model.requests) == 1


def test_routing_cannot_adopt_what_the_verdict_did_not(tmp_path: Path) -> None:
    """분기 함수가 채택이라고 해도, 판정이 채택이 아니면 룰은 바뀌지 않고 실행이 멈춘다."""
    for bad in (STILL, BROAD, "no yaml here"):
        with pytest.raises(RuntimeError, match="채택"):
            run(tmp_path / str(len(bad)), Fake(bad), scripted("adopt"))


def test_routing_that_never_stops_ends_in_an_error_not_in_a_pass(tmp_path: Path) -> None:
    model = Fake(*[STILL] * 60)
    with pytest.raises(GraphRecursionError):
        run(tmp_path, model, scripted(*["retry"] * 60))


def test_a_rule_too_long_to_send_is_held_without_asking(tmp_path: Path) -> None:
    item, sigma, files, benign = scenario(tmp_path)
    item = dataclasses.replace(item, rounds=item.rounds[:1])
    workspace = prepare(item, sigma, files, tmp_path / "work")
    long_rule = RULE.replace("level: high", "level: high\ndescription: " + "x" * 40_000)
    model = Fake()
    solver = AgentSolver(model, PROFILE, knowledge(), route=scripted())
    result = run_item(item, long_rule, solver, workspace, benign)
    assert model.requests == [] and result.final_rule == long_rule
    assert result.rounds[0].ending.startswith("hold") and "길이" in result.rounds[0].ending


# --- 돌려주는 정도 ----------------------------------------------------------------------------


def test_blind_retry_tells_the_model_nothing_but_that_it_was_not_adopted(tmp_path: Path) -> None:
    model = Fake(STILL, "no yaml here", FIXED)
    result = run(
        tmp_path, model, scripted("retry", "retry", "adopt"), Options(feedback=fb.Level.NONE)
    )
    assert result.rounds[0].outcome.adopted
    for request in model.requests[1:]:
        assert request.messages[-1].content == fb.BLIND
    assert AgentSolver(
        model, PROFILE, knowledge(), options=Options(feedback=fb.Level.NONE)
    ).name == ("retry_blind.tiny")


def test_outcome_feedback_leaves_out_the_part_by_part_results(tmp_path: Path) -> None:
    model = Fake(STILL, FIXED)
    run(tmp_path, model, scripted("retry", "adopt"), Options(feedback=fb.Level.OUTCOME))
    told = model.requests[1].messages[-1].content
    assert "Missed events: still not detected." in told and "selection_cli" not in told


def test_fields_the_repair_uses_are_explained_when_the_first_question_did_not(
    tmp_path: Path,
) -> None:
    uses_original = answer(
        "  selection_img:\n    'Image|endswith': '\\net.exe'\n"
        "    'OriginalFileName|endswith': '\\net.exe'\n" + cli("user", "-add") + HELP + COND
    )
    model = Fake(uses_original, FIXED)
    run(tmp_path, model, scripted("retry", "adopt"))
    first, told = model.requests[0].messages[1].content, model.requests[1].messages[-1].content
    assert "- OriginalFileName: " not in first
    assert "Log fields your detection uses:\n- OriginalFileName: File name stored" in told
    # 묶음 안의 조건 하나하나도 따로 보인다: 경로가 없는 값에 `\net.exe`로 끝나는지 물었다.
    assert "- selection_img: no match\n  - Image|endswith: match\n" in told
    assert "  - OriginalFileName|endswith: no match" in told


def test_names_of_runs_say_what_differs_from_the_default() -> None:
    def name(**options) -> str:  # type: ignore[no-untyped-def]
        return AgentSolver(Fake(), PROFILE, knowledge(), ["rename"], Options(**options)).name

    assert name() == "agent.tiny-rename"
    assert name(lookups=True, history=False, limit=2) == "agent_lookups_nohistory_n2.tiny-rename"
    assert name(feedback=fb.Level.OUTCOME) == "agent_outcome.tiny-rename"
    assert name(prompt=1) == "agent-p1.tiny-rename"
    # 돌려주는 글의 예전 판으로 돌린 실행은 이름에 판이 붙는다. 결과를 알려 주지 않는 방식은
    # 판과 무관하게 같은 글을 보내므로 붙지 않는다.
    assert name(feedback_version=1) == "agent_f1.tiny-rename"
    assert name(feedback=fb.Level.OUTCOME, feedback_version=1) == "agent_outcome_f1.tiny-rename"
    assert name(feedback=fb.Level.NONE, feedback_version=1) == "retry_blind.tiny-rename"
    for method in (
        "agent",
        "agent_f1",
        "agent_outcome_f1_lookups_n2",
        "retry_blind",
        "agent_n3",
        "agent_nosearch",
        "agent_nohistory_nosearch_n1",
    ):
        assert graph.Options.from_method(method).method() == method  # type: ignore[union-attr]
    for method in ("agent_f9", "agent_f2", "retry_blind_f1", "plain_rag", "agent_n2_f1"):
        assert graph.Options.from_method(method) is None


# --- 돌려주는 글 2판: 무엇을 고쳐야 하는지 --------------------------------------------------

SAME_GROUP = answer(
    "  selection_img:\n    'Image|endswith': '\\net.exe'\n"
    "    'OriginalFileName|endswith': '\\net.exe'\n" + cli("user", "-add") + HELP + COND
)
IN_CONDITION = FIXED.replace(
    "condition: all of selection_* and not 1 of filter_main_*",
    "condition: selection_img and (CommandLine|contains) and not 1 of filter_main_*",
)


def test_version_2_says_that_entries_of_one_group_are_joined_by_and(tmp_path: Path) -> None:
    """묶음은 맞지 않았는데 그 안의 조건 하나는 맞았다. 1판에서 가장 흔했던 실패다."""
    model = Fake(SAME_GROUP, FIXED)
    run(tmp_path, model, scripted("retry", "adopt"))
    told = model.requests[1].messages[-1].content
    assert "- selection_img: no match\n  - Image|endswith: match\n" in told
    assert (
        "On missed event 1: in `selection_img`, `Image|endswith` matched but "
        "`OriginalFileName|endswith` did not." in told
    )
    assert "joined by AND" in told and "`(selection_img or selection_img_alt)`" in told
    # 묶음이 통째로 맞지 않은 것뿐이면(안의 조건이 따로 보이지 않으면) 이 안내는 붙지 않는다.
    model = Fake(STILL, FIXED)
    run(tmp_path / "plain", model, scripted("retry", "adopt"))
    assert "joined by AND" not in model.requests[1].messages[-1].content


def test_version_2_says_what_a_condition_may_contain(tmp_path: Path) -> None:
    assert IN_CONDITION != FIXED
    model = Fake(IN_CONDITION, FIXED)
    result = run(tmp_path, model, scripted("retry", "adopt"))
    assert result.rounds[0].attempts[0].decision.verdict.value == "reject"  # type: ignore[union-attr]
    told = model.requests[1].messages[-1].content
    assert "- The detection could not be run: " in told
    assert "Your condition is `selection_img and (CommandLine|contains) and not" in told
    assert "belongs inside a group, never in the condition" in told
    # 다른 이유로 실행되지 않은 룰에는 붙지 않는다.
    assert fb.condition_hint("selection and not filter") is None


def test_version_2_says_when_the_same_detection_comes_back(tmp_path: Path) -> None:
    model = Fake(STILL, LOSES, STILL, "no yaml here", FIXED)
    run(tmp_path, model, scripted("retry", "retry", "retry", "retry", "adopt"), Options(limit=5))
    told = [r.messages[-1].content for r in model.requests[1:]]
    assert "exactly the same detection" not in told[0] + told[1] + told[3]
    assert "Your last answer has exactly the same detection as your answer 1." in told[2]
    assert "It was already run, so its result is the same." in told[2]
    # 실행하지 못한 답을 또 낸 경우에는 실행했다고 말하지 않는다.
    model = Fake(BAD_CITE, BAD_CITE, FIXED)
    run(tmp_path / "check", model, scripted("retry", "retry", "adopt"))
    again = model.requests[2].messages[-1].content
    assert "the same detection as your answer 1. It failed the same way." in again


def test_version_1_still_sends_what_it_always_sent(tmp_path: Path) -> None:
    """1판으로 받아 둔 응답을 재생하려면, 1판의 글이 한 글자도 달라지면 안 된다."""
    old = Options(feedback_version=1)
    for name, answers in (("group", (SAME_GROUP,)), ("cond", (IN_CONDITION,)), ("same", (STILL,))):
        model = Fake(*answers, *answers, FIXED)
        run(tmp_path / name, model, scripted("retry", "retry", "adopt"), old)
        sent = "\n".join(r.messages[-1].content for r in model.requests[1:])
        for words in ("joined by AND", "Your condition is", "exactly the same detection"):
            assert words not in sent
    # 2판에 더한 것은 문단 단위다. 그 문단을 빼면 1판의 글과 같다.
    new_model, old_model = Fake(SAME_GROUP, FIXED), Fake(SAME_GROUP, FIXED)
    run(tmp_path / "new", new_model, scripted("retry", "adopt"))
    run(tmp_path / "old", old_model, scripted("retry", "adopt"), old)
    new_text = new_model.requests[1].messages[-1].content.split("\n\n")
    old_text = old_model.requests[1].messages[-1].content.split("\n\n")
    assert [
        part for part in new_text if not part.startswith("On missed event 1: in `selection_img`")
    ] == old_text


def test_the_blind_control_sends_the_same_request_under_both_versions(tmp_path: Path) -> None:
    keys = []
    for version in fb.FEEDBACK_VERSIONS:
        model = Fake(STILL, FIXED)
        options = Options(feedback=fb.Level.NONE, feedback_version=version)
        run(tmp_path / str(version), model, scripted("retry", "adopt"), options)
        keys.append([r.key() for r in model.requests])
    assert keys[0] == keys[1]


# --- 조건의 부분별 결과 -----------------------------------------------------------------------


def test_breakdown_evaluates_every_part_alone(tmp_path: Path) -> None:
    store = make_store(
        tmp_path, [process(NET, "net user evil /add", 7, OriginalFileName="net.exe")]
    )
    rule = RULE.replace(
        "  selection_img:\n    Image|endswith: '\\net.exe'\n",
        "  selection_img:\n    - Image|endswith: '\\cmd.exe'\n"
        "    - Image|endswith: '\\net.exe'\n      OriginalFileName: 'nope'\n",
    )
    sha = run_rule(RULE, store).matches[0].file_sha256
    found = breakdowns(rule, lambda text: run_rule(text, store), [(sha, 7), (sha, 99)])
    assert render(found[(sha, 7)]) == (
        "- selection_img: no match\n"
        "  - alternative 1: no match\n"
        "  - alternative 2: no match\n"
        "    - Image|endswith: match\n"
        "    - OriginalFileName: no match\n"
        "- selection_cli: match\n"
        "- filter_main_help: no match\n"
        "- condition `all of selection_* and not 1 of filter_main_*`: no match"
    )
    assert not found[(sha, 99)].matched  # 없는 이벤트는 어디에도 맞지 않는다
    assert breakdowns("not: [a rule", lambda text: run_rule(text, store), [(sha, 7)]) == {}
    broken = RULE.replace("all of selection_*", "all of nothing_*")
    assert breakdowns(broken, lambda text: run_rule(text, store), [(sha, 7)]) == {}


# --- 조회 도구 --------------------------------------------------------------------------------


def lookup(name: str, **arguments: object) -> Response:
    call = ToolCall(name, json.dumps(arguments))
    return Response("", 1.0, 10, 5, "served", tool_calls=(call,))


def where(value: str) -> list[dict[str, str]]:
    return [{"field": "CommandLine", "op": "contains", "value": value}]


def test_the_model_can_look_things_up_before_it_answers(tmp_path: Path) -> None:
    model = Fake(
        lookup("search_events", logset="synthetic", where=where("net")),
        lookup("search_events", logset="nowhere", where=where("net")),
        lookup("search_events", logset="attack", where=where("evil"), limit="many"),
        FIXED,
    )
    result = run(tmp_path, model, scripted("adopt"), Options(lookups=True))
    (trace,) = result.rounds
    assert trace.outcome.adopted and len(model.requests) == 4
    assert [(e["tool"], e["ok"]) for e in trace.log if e["step"] == "lookup"] == [
        ("search_events", True),
        ("search_events", False),
        ("search_events", False),
    ]
    first, _, _, last = model.requests
    assert [t["name"] for t in first.tools] == ["search_events", "field_values", "test_detection"]
    assert "## Lookup tools" in first.messages[1].content
    # 조회를 요청한 답과 그 결과가 짝을 지어 대화에 들어간다.
    roles = [m.role for m in last.messages]
    assert roles == [
        "system",
        "user",
        "assistant",
        "tool",
        "assistant",
        "tool",
        "assistant",
        "tool",
    ]
    assert last.messages[2].tool_calls[0].id == last.messages[3].tool_call_id == "call_1"
    found = json.loads(last.messages[3].content)
    assert found["matched"] == 1 and found["events"][0]["fields"]["CommandLine"] == "net view"
    # 허용하지 않은 묶음과 틀린 인자는 실행되지 않고, 실패했다고 돌아간다.
    assert json.loads(last.messages[5].content)["error"].startswith("not_allowed")
    assert json.loads(last.messages[7].content)["error"].startswith("invalid_input")


def test_lookups_cannot_see_logs_of_rounds_that_have_not_come_yet(tmp_path: Path) -> None:
    """공격 로그 저장소에는 다음 회차의 변형도 들어 있다. 조회는 지금까지 온 것만 본다."""
    model = Fake(
        lookup("search_events", logset="attack", where=where("evil")),
        lookup("search_events", logset="attack", where=where('us"e"r')),
        lookup(
            "test_detection",
            detection={"sel": {"CommandLine|contains": "evil"}, "condition": "sel"},
        ),
        FIXED,
    )
    run(tmp_path, model, scripted("adopt"), Options(lookups=True), rounds=2)
    results = [json.loads(m.content) for m in model.requests[-1].messages if m.role == "tool"]
    assert results[0]["matched"] == 2  # 원본과 이번 회차의 로그. 다음 회차의 로그는 세지 않는다
    assert results[1]["matched"] == 0  # 다음 회차의 로그에만 있는 글
    hits = {r["logset"]: r["matches"] for r in results[2]["results"]}
    assert hits == {"attack": 2, "synthetic": 0}


def test_lookups_cannot_read_fields_that_are_kept_from_the_repair(tmp_path: Path) -> None:
    hidden = [{"field": "Computer", "op": "contains", "value": "test"}]
    model = Fake(
        lookup("search_events", logset="attack", where=hidden),
        lookup("test_detection", detection={"sel": {"Computer|contains": "t"}, "condition": "sel"}),
        FIXED,
    )
    run(tmp_path, model, scripted("adopt"), Options(lookups=True))
    results = [json.loads(m.content) for m in model.requests[-1].messages if m.role == "tool"]
    assert all(r["error"].startswith("not_allowed") for r in results)


def test_lookups_stop_at_the_limit(tmp_path: Path) -> None:
    calls = tuple(
        ToolCall("search_events", json.dumps({"logset": "attack", "where": where("evil")}))
        for _ in range(3)
    )
    many = Response("", 1.0, 10, 5, "served", tool_calls=calls)
    model = Fake(many, many, FIXED)
    result = run(tmp_path, model, scripted("adopt"), Options(lookups=True))
    assert sum(e["step"] == "lookup" for e in result.rounds[0].log) == MAX_LOOKUPS
    # 한도를 다 쓰면 다음 질문에는 도구가 없다. 모델은 답을 써야 한다.
    assert [bool(r.tools) for r in model.requests] == [True, True, False]
    assert len(model.requests) == 3


@pytest.mark.parametrize("asked", [MAX_LOOKUPS, MAX_LOOKUPS + 3, 20])
def test_lookups_asked_for_at_once_all_run_or_the_model_is_told(tmp_path: Path, asked: int) -> None:
    """한꺼번에 요청한 조회를 말없이 버리지 않는다. 첫 실행에서 73번 가운데 24번이 버려졌다."""
    call = ToolCall("search_events", json.dumps({"logset": "attack", "where": where("evil")}))
    many = Response("", 1.0, 10, 5, "served", tool_calls=(call,) * asked)
    model = Fake(many, FIXED)
    (trace,) = run(tmp_path, model, scripted("adopt"), Options(lookups=True)).rounds
    ran = [e for e in trace.log if e["step"] == "lookup"]
    assert len(ran) == MAX_LOOKUPS and all(e["ok"] for e in ran)
    said, *results = model.requests[1].messages[2:]
    # 요청 하나에 결과 하나가 짝을 짓는다.
    assert [c.id for c in said.tool_calls] == [r.tool_call_id for r in results]
    told = [json.loads(r.content).get("error", "") for r in results]
    assert told[:MAX_LOOKUPS] == [""] * MAX_LOOKUPS
    assert all(t.startswith("not run: no lookups left") for t in told[MAX_LOOKUPS:])
    unread = asked - len(results)
    assert unread == max(0, asked - graph.CALLS_READ)
    assert not unread or told[-1].endswith(f"({unread} more calls were not run)")


def test_the_first_lookup_setting_can_still_be_replayed(tmp_path: Path) -> None:
    options = Options.from_method("agent_lookups_t3")
    assert options is not None and options.per_turn == 3
    call = ToolCall("search_events", json.dumps({"logset": "attack", "where": where("evil")}))
    model = Fake(Response("", 1.0, 10, 5, "served", tool_calls=(call,) * 6), FIXED)
    run(tmp_path, model, scripted("adopt"), options)
    assert sum(m.role == "tool" for m in model.requests[1].messages) == 3


def test_lookup_results_never_push_the_conversation_over_its_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """모델 서버는 문맥 한도를 넘는 요청의 앞을 말없이 자른다. 그래서 넘기 전에 멈춘다."""
    every = [{"field": "Image", "op": "contains", "value": "exe"}]
    sent: list[int] = []

    class Measuring(Fake):
        def complete(self, request: Request) -> Response:
            raw = [
                {
                    "content": m.content,
                    "tool_calls": [
                        {"name": c.name, "arguments": c.arguments} for c in m.tool_calls
                    ],
                }
                for m in request.messages
            ]
            sent.append(graph.conversation_chars(raw, request.tools))
            return super().complete(request)

    def script() -> list[Response | str]:
        return [
            lookup("search_events", logset="attack", where=every, limit=5),
            lookup("search_events", logset="attack", where=every, limit=5),
            # 모델이 인자를 지나치게 길게 쓰면 부르지 않고, 그 글을 대화에 되넣지도 않는다.
            lookup("search_events", logset="attack", where=where("x" * 5000)),
            FIXED,
        ]

    # 먼저 한도가 넉넉할 때의 길이를 잰다.
    run(tmp_path / "wide", Measuring(*script()), scripted("adopt"), Options(lookups=True))
    first, one_result = sent[0], sent[1] - sent[0]
    assert one_result > 300 and sent[3] - sent[2] < 300  # 긴 인자는 대화에 들어가지 않았다
    # 이제 조회 결과 하나만 들어갈 만큼으로 줄인다.
    limit = first + 2000 + one_result + 100
    monkeypatch.setattr(graph, "CONVERSATION_CHARS", limit)
    sent.clear()
    model = Measuring(*script())
    result = run(tmp_path / "tight", model, scripted("adopt"), Options(lookups=True))
    assert max(sent) <= limit
    results = [json.loads(m.content) for m in model.requests[-1].messages if m.role == "tool"]
    assert "matched" in results[0]
    assert results[1] == {"error": "no room left; answer now"}
    assert results[2]["error"].startswith("invalid_input")
    assert [e["ok"] for e in result.rounds[0].log if e["step"] == "lookup"] == [True, False, False]
    assert result.rounds[0].outcome.adopted


def test_without_lookups_the_request_carries_no_tools(tmp_path: Path) -> None:
    model = Fake(lookup("search_events", logset="attack", where=where("evil")))
    # 도구를 주지 않았는데 모델이 도구를 요청하면, 그 요청은 무시되고 글(빈 글)을 답으로 읽는다.
    result = run(tmp_path, model, scripted("hold"))
    assert (
        model.requests[0].tools == ()
        and "## Lookup tools" not in model.requests[0].messages[1].content
    )
    assert result.rounds[0].attempts[0].decision is None


# --- 끊겼다가 잇기, 사람의 승인, 재생 ---------------------------------------------------------


def test_a_round_cut_off_in_the_middle_resumes_from_the_saved_state(tmp_path: Path) -> None:
    whole = run(tmp_path / "whole", Fake(STILL, FIXED), scripted("retry", "adopt"))

    item, sigma, files, benign = scenario(tmp_path / "cut")
    item = dataclasses.replace(item, rounds=item.rounds[:1])
    workspace = prepare(item, sigma, files, tmp_path / "cut" / "work")
    saved = tmp_path / "state" / "graph.sqlite"

    def attempt(model: Fake, route) -> ItemRun:  # type: ignore[no-untyped-def]
        # 부를 때마다 풀이를 새로 만든다. 새 프로세스에서 다시 시작한 것과 같다.
        solver = AgentSolver(model, PROFILE, knowledge(), route=route, checkpoints=saved)
        return run_item(item, RULE, solver, workspace, benign)

    model = Fake(STILL, ConnectionError("끊겼다"))
    with pytest.raises(ConnectionError):
        attempt(model, scripted("retry"))
    assert len(model.requests) == 2

    # 첫 답은 다시 묻지 않고, 끊긴 질문부터 잇는다.
    again = Fake(FIXED)
    resumed = attempt(again, scripted("adopt"))
    assert len(again.requests) == 1 and again.requests[0].key() == model.requests[1].key()
    assert resumed.outcome == whole.outcome and resumed.final_rule == whole.final_rule
    assert [e["step"] for e in resumed.rounds[0].log] == [e["step"] for e in whole.rounds[0].log]

    # 끝난 회차를 또 부르면 묻지도 돌리지도 않고 같은 결과를 준다.
    once_more = attempt(Fake(), scripted())
    assert once_more.outcome == whole.outcome and once_more.rounds[0].log == resumed.rounds[0].log


@pytest.mark.parametrize("approved", [True, False])
def test_with_approval_on_a_person_decides_before_the_rule_changes(
    tmp_path: Path, approved: bool
) -> None:
    item, sigma, files, benign = scenario(tmp_path)
    item = dataclasses.replace(item, rounds=item.rounds[:1])
    workspace = prepare(item, sigma, files, tmp_path / "work")
    model = Fake(FIXED)
    solver = AgentSolver(
        model,
        PROFILE,
        knowledge(),
        options=Options(approval=True),
        route=scripted("adopt"),
        checkpoints=tmp_path / "graph.sqlite",
    )
    with pytest.raises(AwaitingApproval) as waiting:
        run_item(item, RULE, solver, workspace, benign)
    question = waiting.value.question
    assert "CommandLine|re|all" in question["rule"] and question["reasons"]

    class Answering:
        """멈춘 회차에 사람의 답을 넣어 이어 가는 풀이."""

        name = solver.name

        def solve(self, bench):  # type: ignore[no-untyped-def]
            return solver.solve(bench, {"approved": approved, "by": "analyst"})

    result = run_item(item, RULE, Answering(), workspace, benign)
    (trace,) = result.rounds
    assert trace.outcome.adopted is approved and len(model.requests) == 1
    assert (result.final_rule != RULE) is approved
    assert trace.log[-2] == {"step": "approve", "approved": approved, "by": "analyst"}
    if not approved:
        assert trace.ending == "hold: 사람이 승인하지 않았다"


def test_an_agent_run_can_be_replayed_from_the_stored_answers(tmp_path: Path) -> None:
    store = tmp_path / "answers.jsonl"
    call = lookup("search_events", logset="attack", where=where("evil"))
    live = Recorded(Fake(call, STILL, FIXED), store)
    options = Options(lookups=True)
    first = run(tmp_path / "live", live, scripted("retry", "adopt"), options, rounds=2)
    assert len(live.used) == 3 and first.rounds[0].outcome.adopted
    assert first.rounds[1].outcome.first_hit  # 첫 회차의 수정이 다음 회차의 변형도 잡는다

    replay = Recorded(None, None, known=load_responses([store]))
    again = run(tmp_path / "replay", replay, scripted("retry", "adopt"), options, rounds=2)
    assert again.outcome == first.outcome and again.final_rule == first.final_rule
    assert [r["key"] for r in replay.used] == [r["key"] for r in live.used]

    # 저장된 답이 없는 질문이 나오면 지어내지 않고 멈춘다.
    other = Recorded(None, None, known=load_responses([store]))
    with pytest.raises(MissingResponse):
        run(
            tmp_path / "other",
            other,
            scripted("retry"),
            Options(feedback=fb.Level.OUTCOME, lookups=True),
        )


def test_without_search_no_reference_material_reaches_the_model(tmp_path: Path) -> None:
    def asked(name: str, options: Options) -> str:
        model = Fake(*[LOSES] * 4)
        (tmp_path / name).mkdir()
        run(tmp_path / name, model, scripted("retry", "retry", "retry", "hold"), options)
        return "\n".join(m.content for r in model.requests for m in r.messages if m.role == "user")

    texts = [doc.text for doc in knowledge().docs]
    given = asked("with", Options())
    assert "## Reference material" in given
    assert any(text in given for text in texts)
    without = asked("without", Options(search=False))
    assert "## Reference material" not in without
    assert not any(text in without for text in texts)


DROPS_ADD = answer(IMG + cli("user") + HELP + COND)


def test_a_repair_that_lost_a_condition_is_held_and_the_model_is_told_which(
    tmp_path: Path,
) -> None:
    model = Fake(DROPS_ADD, FIXED)
    result = run(tmp_path, model, scripted("retry", "adopt"), check_conditions=True)
    first, second = result.rounds[0].attempts
    assert first.decision is not None and first.decision.verdict.value == "hold"
    assert "CommandLine: /add" in first.decision.reasons[0]
    assert second.decision is not None and second.decision.verdict.value == "adopt"
    told = model.requests[1].messages[-1].content
    assert "Conditions lost: the original rule needs `/add` in CommandLine" in told


def test_without_the_check_a_lost_condition_goes_unnoticed(tmp_path: Path) -> None:
    result = run(tmp_path, Fake(DROPS_ADD), scripted("adopt"))
    assert result.rounds[0].outcome.adopted
