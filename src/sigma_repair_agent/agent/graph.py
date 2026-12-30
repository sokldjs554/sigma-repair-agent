"""한 회차를 푸는 상태 그래프.

    접수 → 질문 ⇄ 조회
             ↓
            검사 → 실행 → 분기 → 채택 (사람 승인을 켜면 승인을 거친다)
             └──────────→ 분기 → 재시도 → 결과를 돌려줌 → 질문
                                → 보류

- 질문: 모델에 한 번 묻는다. 모델은 수정안을 쓰거나, 조회 도구를 불러 달라고 한다.
- 조회: 모델이 고른 읽기 전용 도구를 부른다. 모델이 고를 수 있는 것은 이것뿐이다.
- 검사: 답을 수정안으로 읽고 실행 전 검사를 한다. 걸리면 실행하지 않는다.
- 실행: 수정안을 놓친 로그, 예전 공격 로그, 정상 로그에 돌리고 `judge`(U1의 `decide`)로 판정한다.
  이 단계는 모델의 선택과 무관하게 항상 이 순서로 돈다. 검증을 건너뛰는 길은 그래프에 없다.
- 분기: `route`(U4)가 채택·재시도·보류를 정한다.

상태에는 글과 숫자만 둔다. 그래야 어디서 끊겨도 저장해 둔 상태에서 그대로 이어 갈 수 있다.
로그, 모델 연결, 도구 같은 것은 상태에 넣지 않고 노드가 `Deps`에서 꺼내 쓴다.
"""

import json
import operator
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, TypedDict

import yaml
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from sigma_repair_agent.agent import feedback as fb
from sigma_repair_agent.agent.probe import breakdowns
from sigma_repair_agent.agent.routing import MAX_PROPOSALS, Route, Routing, route
from sigma_repair_agent.knowledge.store import Knowledge
from sigma_repair_agent.llm.client import ChatClient, Message, Request, ToolCall
from sigma_repair_agent.llm.models import ModelProfile
from sigma_repair_agent.repair.episode import Bench
from sigma_repair_agent.repair.judge import judge
from sigma_repair_agent.repair.prompt import (
    CURRENT_PROMPT,
    PROMPT_CHARS,
    build_messages,
    parse_answer,
    prompt_chars,
    retrieve,
)
from sigma_repair_agent.repair.proposal import (
    Attempt,
    Citation,
    Problem,
    Proposal,
    detection_fields,
)
from sigma_repair_agent.tools.base import Scope, ToolError, spec
from sigma_repair_agent.tools.registry import TOOLS, call_tool
from sigma_repair_agent.verdict import Decision, Verdict

MAX_LOOKUPS = 6  # 한 회차에서 모델이 부를 수 있는 조회의 수
# 모델의 답 하나에서 읽는 조회 요청의 수. 한 회차의 한도(MAX_LOOKUPS)를 넘은 것은 실행하지 않고
# 실행하지 않았다고 돌려준다. 이보다 많으면 마지막 결과에 몇 개를 더 버렸는지 적는다.
CALLS_READ = 2 * MAX_LOOKUPS
RESULT_CHARS = 4000  # 조회 결과 하나를 이보다 길게 대화에 넣지 않는다
ANSWER_CHARS = 8000  # 모델의 지난 답을 이보다 길게 대화에 넣지 않는다
ARGUMENT_CHARS = 1000  # 모델이 쓴 조회 인자를 이보다 길게 받지 않는다
# 모델에 보내는 대화 전체(도구의 설명 포함)의 상한. 첫 질문의 상한에 지난 답 하나와 돌려주는 글의
# 몫을 더했다. 넘으면 묻지 않는다. 모델 서버는 문맥 한도를 넘는 요청의 앞부분을 말없이 잘라 낸다.
# 그러면 지시문이 빠진 채로 답을 받게 된다.
#
# 글자 수로 세는 근거: 평가에 쓰는 모델의 저장된 요청 17개에서 토큰 하나가 3.4~4.2자였다. 3.3자로
# 잡아도 46,000자는 14,000토큰이 안 되고, 답의 몫 2,000토큰을 더해도 CONTEXT_TOKENS 안이다.
CONVERSATION_CHARS = PROMPT_CHARS + 10_000
CONTEXT_TOKENS = 16_384  # 모델 서버를 띄울 때 주는 문맥 한도. 이보다 작게 띄우면 안 된다
TOO_LONG = "룰과 로그가 모델에 보낼 수 있는 길이를 넘는다"


@dataclass(frozen=True)
class Options:
    """에이전트의 설정. 하나씩 바꿔 가며 무엇이 도움이 됐는지 잰다."""

    feedback: fb.Level = fb.Level.FULL
    lookups: bool = False  # 모델이 조회 도구를 부를 수 있는가
    # 답 하나에서 실행하는 조회의 수. None이면 한 회차의 한도까지 모두 실행한다. 3은 첫 실행의
    # 설정이다: 넷째부터 말없이 버렸다. 그때 받은 응답을 재생하려고 남겨 두었다.
    per_turn: int | None = None
    history: bool = True  # 같은 룰에서 앞 회차에 채택된 수정의 진단을 알려 주는가
    # 찾아온 자료(기법 설명, 필드 사전, 수정 노트, 비슷한 룰)를 주는가. 끄면 룰과 로그만 준다.
    search: bool = True
    limit: int = MAX_PROPOSALS  # 한 회차에서 받아 볼 수정안의 수
    approval: bool = False  # 채택하기 전에 사람의 승인을 받는가. 평가에서는 끈다
    prompt: int = CURRENT_PROMPT  # 지시문의 판
    feedback_version: int = fb.CURRENT_FEEDBACK  # 돌려주는 글의 판

    def method(self) -> str:
        """실행의 이름에 쓰는 방식 이름. 기본 설정과 다른 것만 이름에 드러난다."""
        name = "retry_blind" if self.feedback is fb.Level.NONE else "agent"
        if self.feedback is fb.Level.OUTCOME:
            name += "_outcome"
        # 결과를 알려 주지 않는 방식은 돌려주는 글이 판과 무관하게 같다. 이름에 판을 붙이지 않는다.
        if self.feedback is not fb.Level.NONE and self.feedback_version != fb.CURRENT_FEEDBACK:
            name += f"_f{self.feedback_version}"
        if self.lookups:
            name += "_lookups" + (f"_t{self.per_turn}" if self.per_turn else "")
        if not self.history:
            name += "_nohistory"
        if not self.search:
            name += "_nosearch"
        if self.limit != MAX_PROPOSALS:
            name += f"_n{self.limit}"
        return name

    @classmethod
    def from_method(cls, method: str, prompt: int = CURRENT_PROMPT) -> "Options | None":
        """방식 이름에서 설정을 되살린다. 에이전트의 이름이 아니면 None이다."""
        found = re.fullmatch(
            r"(agent|retry_blind)(_outcome)?(?:_f(\d+))?(_lookups)?(?:_t(\d+))?"
            r"(_nohistory)?(_nosearch)?(?:_n(\d+))?",
            method,
        )
        if found is None:
            return None
        base, outcome, version, lookups, per_turn, nohistory, nosearch, limit = found.groups()
        level = fb.Level.NONE if base == "retry_blind" else fb.Level.FULL
        if version and int(version) not in fb.FEEDBACK_VERSIONS:
            return None
        options = cls(
            feedback_version=int(version) if version else fb.CURRENT_FEEDBACK,
            feedback=fb.Level.OUTCOME if outcome else level,
            lookups=bool(lookups),
            per_turn=int(per_turn) if per_turn else None,
            history=not nohistory,
            search=not nosearch,
            limit=int(limit) if limit else MAX_PROPOSALS,
            prompt=prompt,
        )
        return options if options.method() == method else None


@dataclass(frozen=True)
class Deps:
    """노드가 쓰는 것. 상태에 넣지 않는다."""

    bench: Bench
    client: ChatClient
    profile: ModelProfile
    knowledge: Knowledge  # 숨기는 종류의 자료는 이미 빠져 있다. 검색을 껐으면 비어 있다
    options: Options
    scope: Scope | None = None  # 조회 도구가 닿을 수 있는 것. 조회를 켰을 때만 쓴다
    route: Callable[[Sequence[Attempt], int], Routing] = route
    note: tuple[tuple[str, str], ...] = ()  # 저장하는 응답에 함께 적는 것


class RoundState(TypedDict, total=False):
    messages: list[dict[str, Any]]  # 다음에 모델에 보낼 대화
    reply: dict[str, Any]  # 모델의 마지막 답: 글과 조회 요청
    lookups: int  # 이번 회차에서 부른 조회의 수
    attempts: list[dict[str, Any]]  # 지금까지 낸 수정안과 그 결과
    route: str
    reason: str
    candidate: int | None
    ending: str  # "adopt" 또는 "hold". 있으면 회차가 끝났다
    log: Annotated[list[dict[str, Any]], operator.add]  # 있었던 일. 덧붙이기만 한다


# ---------------------------------------------------------------------------
# 상태에 넣는 글과 숫자를, 코드가 쓰는 모양으로 바꾼다


def to_message(raw: dict[str, Any]) -> Message:
    calls = tuple(ToolCall(c["name"], c["arguments"], c["id"]) for c in raw.get("tool_calls", ()))
    return Message(raw["role"], raw["content"], calls, raw.get("tool_call_id", ""))


def _plain(role: str, content: str) -> dict[str, Any]:
    return {"role": role, "content": content}


def conversation_chars(messages: Sequence[dict[str, Any]], tools: Sequence[Any] = ()) -> int:
    """모델에 보내는 것의 길이. 대화의 글, 조회 요청의 인자, 도구의 설명을 모두 센다."""
    total = sum(len(json.dumps(tool, ensure_ascii=False)) for tool in tools)
    for message in messages:
        total += len(message["content"])
        total += sum(len(c["name"]) + len(c["arguments"]) for c in message.get("tool_calls", ()))
    return total


def to_attempt(raw: dict[str, Any]) -> Attempt:
    proposal = Proposal(
        rule=raw["rule"],
        diagnosis=raw["diagnosis"],
        citations=tuple(Citation(int(r), str(f), str(v)) for r, f, v in raw["citations"]),
        invalid=raw["invalid"],
        invalid_en=raw["invalid_en"],
    )
    verdict = raw.get("verdict")
    decision = Decision(Verdict(verdict), tuple(raw["reasons"])) if verdict else None
    return Attempt(proposal, tuple(raw["problems"]), decision)


def _from_proposal(answer: str, proposal: Proposal, problems: Sequence[Problem]) -> dict[str, Any]:
    return {
        "answer": answer,
        "rule": proposal.rule,
        "diagnosis": proposal.diagnosis,
        "citations": [[c.record_id, c.field, c.value] for c in proposal.citations],
        "invalid": proposal.invalid,
        "invalid_en": proposal.invalid_en,
        "problems": [p.ko for p in problems],
        "problems_en": [p.en for p in problems],
        "verdict": None,
        "reasons": [],
        "outcome": [],
        "details": [],
    }


def _summary(raw: dict[str, Any]) -> str:
    problems = [Problem(ko, en) for ko, en in zip(raw["problems"], raw["problems_en"], strict=True)]
    return fb.summary(problems, raw["outcome"])


# ---------------------------------------------------------------------------
# 그래프


def build_graph(deps: Deps) -> StateGraph[RoundState]:
    bench, options, case = deps.bench, deps.options, deps.bench.case
    lookups_on = options.lookups and deps.scope is not None

    def intake(state: RoundState) -> dict[str, Any]:
        sections: list[str] = []
        if options.history and case.history:
            lines = "\n".join(f"{n}. {p.diagnosis}" for n, p in enumerate(case.history, start=1))
            sections.append(
                "## Earlier repairs of this rule\n\n"
                "The rule you are given already includes these repairs, oldest first:\n" + lines
            )
        if lookups_on and deps.scope is not None:
            sets = ", ".join(sorted(deps.scope.logsets))
            sections.append(
                "## Lookup tools\n\n"
                "Before you answer you may call the lookup tools, for example to see how common "
                f"a value is in ordinary activity. Log sets: {sets}. You can make at most "
                f"{MAX_LOOKUPS} calls. After that, answer in the required format."
            )
        context = retrieve(deps.knowledge, case)
        messages = build_messages(case, context, options.prompt, sections)
        if prompt_chars(messages) > PROMPT_CHARS:
            # 잘라서 보내면 룰의 일부만 보고 고치게 된다. 묻지 않고 실패로 적는다.
            failed = _from_proposal("", Proposal("", "", (), invalid=TOO_LONG), [])
            failed["problems"] = [f"출력이 정해진 형식이 아니다: {TOO_LONG}"]
            failed["problems_en"] = ["The rule and the events are too long to send."]
            return {
                "attempts": [failed],
                "route": Route.HOLD.value,
                "reason": TOO_LONG,
                "candidate": None,
                "log": [{"step": "intake", "asked": False}],
            }
        return {
            "messages": [_plain(m.role, m.content) for m in messages],
            "attempts": [],
            "lookups": 0,
            "log": [{"step": "intake", "asked": True}],
        }

    def ask(state: RoundState) -> dict[str, Any]:
        tools: tuple[dict[str, Any], ...] = ()
        if lookups_on and state.get("lookups", 0) < MAX_LOOKUPS:
            tools = tuple(spec(tool) for tool in TOOLS)
        request = Request(
            model=deps.profile.served,
            messages=tuple(to_message(m) for m in state["messages"]),
            max_tokens=deps.profile.max_tokens,
            extra=deps.profile.extra,
            note=deps.note,
            tools=tools,
        )
        reply = deps.client.complete(request)
        calls = [[c.name, c.arguments] for c in reply.tool_calls] if tools else []
        return {
            "reply": {"text": reply.text, "tool_calls": calls},
            "log": [{"step": "ask", "lookups_requested": len(calls)}],
        }

    def lookup(state: RoundState) -> dict[str, Any]:
        assert deps.scope is not None
        used = state.get("lookups", 0)
        asked = state["reply"]["tool_calls"]
        requested = asked[: options.per_turn or CALLS_READ]
        unread = 0 if options.per_turn else len(asked) - len(requested)
        calls: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        events = []
        said = state["reply"]["text"][:ANSWER_CHARS]
        # 조회 결과가 들어갈 자리. 대화가 상한을 넘지 않게, 남은 자리보다 긴 결과는 넣지 않는다.
        # 실패했다고 알리는 글(하나에 300자까지)의 몫으로 2,000자를 남겨 둔다.
        specs = [spec(tool) for tool in TOOLS]
        room = CONVERSATION_CHARS - 2000 - conversation_chars(state["messages"], specs) - len(said)
        for index, (name, arguments) in enumerate(requested):
            call_id = f"call_{used + index + 1}"
            too_long = len(arguments) > ARGUMENT_CHARS
            over = used + index >= MAX_LOOKUPS
            name = name[:80]
            # 실행하지 않는 요청의 인자는 대화에 옮기지 않는다. 자리만 차지한다.
            drop = too_long or (over and not options.per_turn)
            calls.append({"id": call_id, "name": name, "arguments": "{}" if drop else arguments})
            room -= len(name) + len(calls[-1]["arguments"])
            if over:
                error_text = "no lookups left; answer now"
                if not options.per_turn:
                    error_text = "not run: " + error_text
                if unread and index == len(requested) - 1:
                    error_text += f" ({unread} more calls were not run)"
                body: dict[str, Any] = {"error": error_text}
                ok = False
            elif too_long:
                body, ok = {"error": "invalid_input: the arguments are too long"}, False
            else:
                try:
                    body, ok = call_tool(deps.scope, name, arguments), True
                except ToolError as error:
                    # 도구가 실패하면 실패했다고 돌려준다. 빈 결과로 바꾸지 않는다.
                    body, ok = {"error": f"{error.code}: {error}"[:300]}, False
            text = json.dumps(body, ensure_ascii=False, sort_keys=True)
            if len(text) > RESULT_CHARS:
                text, ok = json.dumps({"error": "the result is too long to return"}), False
            elif ok and len(text) > room:
                text, ok = json.dumps({"error": "no room left; answer now"}), False
            room -= len(text) if ok else 0
            results.append({"role": "tool", "content": text, "tool_call_id": call_id})
            step = "lookup_not_run" if over and not options.per_turn else "lookup"
            events.append({"step": step, "tool": name, "ok": ok})
        assistant = {"role": "assistant", "content": said, "tool_calls": calls}
        return {
            "messages": [*state["messages"], assistant, *results],
            "lookups": used + len(requested),
            "log": events,
        }

    def check(state: RoundState) -> dict[str, Any]:
        answer = state["reply"]["text"]
        proposal = parse_answer(answer, case)
        problems = bench.explain(proposal)
        attempt = _from_proposal(answer, proposal, problems)
        return {
            "attempts": [*state["attempts"], attempt],
            "log": [{"step": "check", "problems": len(problems)}],
        }

    def execute(state: RoundState) -> dict[str, Any]:
        attempt = dict(state["attempts"][-1])
        rule = attempt["rule"]
        evidence = bench.measure(rule)
        decision = judge(evidence)
        result = bench.run(rule, bench.visible)
        attempt["verdict"] = decision.verdict.value
        attempt["reasons"] = list(decision.reasons)
        attempt["outcome"] = fb.outcome_lines(evidence, result, case.earlier)
        hints: list[str] = []
        if options.feedback is fb.Level.FULL:
            attempt["details"], hints = _details(deps, rule, evidence, state)
        if fb.could_not_run(evidence):
            hint = fb.condition_hint(_condition(rule))
            hints += [hint] if hint else []
        if options.feedback_version >= 2:
            attempt["hints"] = hints  # 1판에서는 돌려주지 않는다
        return {
            "attempts": [*state["attempts"][:-1], attempt],
            "log": [{"step": "execute", "verdict": decision.verdict.value}],
        }

    def decide_route(state: RoundState) -> dict[str, Any]:
        attempts = [to_attempt(raw) for raw in state["attempts"]]
        routing = deps.route(attempts, options.limit)
        last = attempts[-1].decision
        if routing.route is Route.ADOPT and (last is None or last.verdict is not Verdict.ADOPT):
            # 채택은 판정(U1)이 채택일 때만 된다. 분기 함수가 무엇을 돌려주든 넘기지 않는다.
            raise RuntimeError("판정이 채택이 아닌 수정안을 채택으로 보내려 했다")
        if routing.candidate is not None and not 0 <= routing.candidate < len(attempts):
            raise RuntimeError("사람에게 보여 줄 수정안으로 없는 번호를 골랐다")
        step: dict[str, Any] = {
            "step": "route",
            "route": routing.route.value,
            "reason": routing.reason,
        }
        if routing.candidate is not None:
            step["candidate"] = routing.candidate  # 사람에게 보여 줄 수정안의 번호(0부터)
        return {
            "route": routing.route.value,
            "reason": routing.reason,
            "candidate": routing.candidate,
            "log": [step],
        }

    def give_feedback(state: RoundState) -> dict[str, Any]:
        *older, last = state["attempts"]
        problems = [
            Problem(ko, en) for ko, en in zip(last["problems"], last["problems_en"], strict=True)
        ]
        repeat = ""
        if options.feedback_version >= 2 and last["rule"]:
            same = [n for n, raw in enumerate(older, start=1) if raw["rule"] == last["rule"]]
            if same:
                was_run = older[same[0] - 1]["verdict"] is not None
                repeat = fb.repeat_note(same[0], was_run)
        text = fb.compose(
            options.feedback,
            problems=problems,
            outcome=last["outcome"],
            details=last["details"],
            older=[_summary(raw) for raw in older],
            repeat=repeat,
            hints=last.get("hints", ()),
        )
        # 첫 질문, 가장 최근의 답, 돌려주는 글만 남긴다. 그 앞의 답은 한 줄씩으로 줄여 넣었다.
        system, first = state["messages"][0], state["messages"][1]
        messages = [system, first, _plain("assistant", last["answer"][:ANSWER_CHARS])]
        messages.append(_plain("user", text))
        specs = [spec(tool) for tool in TOOLS] if lookups_on else []
        if conversation_chars(messages, specs) > CONVERSATION_CHARS:
            return {
                "route": Route.HOLD.value,
                "reason": "다시 묻기에는 대화가 모델에 보낼 수 있는 길이를 넘는다",
                "log": [{"step": "feedback", "asked": False}],
            }
        return {"messages": messages, "log": [{"step": "feedback", "asked": True}]}

    def approve(state: RoundState) -> dict[str, Any]:
        last = state["attempts"][-1]
        answer = interrupt(
            {
                "question": "이 수정안으로 룰을 바꿀까요?",
                "rule": last["rule"],
                "diagnosis": last["diagnosis"],
                "reasons": last["reasons"],
            }
        )
        approved = isinstance(answer, dict) and answer.get("approved") is True
        by = str(answer.get("by", "")) if isinstance(answer, dict) else ""
        if approved:
            return {"log": [{"step": "approve", "approved": True, "by": by}]}
        return {
            "route": Route.HOLD.value,
            "reason": "사람이 승인하지 않았다",
            "candidate": len(state["attempts"]) - 1,
            "log": [{"step": "approve", "approved": False, "by": by}],
        }

    def adopt(state: RoundState) -> dict[str, Any]:
        return {"ending": Route.ADOPT.value, "log": [{"step": "adopt"}]}

    def hold(state: RoundState) -> dict[str, Any]:
        return {"ending": Route.HOLD.value, "log": [{"step": "hold"}]}

    def after_intake(state: RoundState) -> str:
        return "hold" if state.get("route") == Route.HOLD.value else "ask"

    def after_ask(state: RoundState) -> str:
        return "lookup" if state["reply"]["tool_calls"] else "check"

    def after_check(state: RoundState) -> str:
        return "route" if state["attempts"][-1]["problems"] else "execute"

    def after_route(state: RoundState) -> str:
        chosen = state["route"]
        if chosen == Route.ADOPT.value:
            return "approve" if options.approval else "adopt"
        return "feedback" if chosen == Route.RETRY.value else "hold"

    def after_feedback(state: RoundState) -> str:
        return "hold" if state["route"] == Route.HOLD.value else "ask"

    def after_approve(state: RoundState) -> str:
        return "hold" if state["route"] == Route.HOLD.value else "adopt"

    graph = StateGraph(RoundState)
    graph.add_node("intake", intake)
    graph.add_node("ask", ask)
    graph.add_node("lookup", lookup)
    graph.add_node("check", check)
    graph.add_node("execute", execute)
    graph.add_node("route", decide_route)
    graph.add_node("feedback", give_feedback)
    graph.add_node("approve", approve)
    graph.add_node("adopt", adopt)
    graph.add_node("hold", hold)
    graph.add_edge(START, "intake")
    graph.add_conditional_edges("intake", after_intake, ["ask", "hold"])
    graph.add_conditional_edges("ask", after_ask, ["lookup", "check"])
    graph.add_edge("lookup", "ask")
    graph.add_conditional_edges("check", after_check, ["execute", "route"])
    graph.add_edge("execute", "route")
    graph.add_conditional_edges("route", after_route, ["approve", "adopt", "feedback", "hold"])
    graph.add_conditional_edges("feedback", after_feedback, ["ask", "hold"])
    graph.add_conditional_edges("approve", after_approve, ["adopt", "hold"])
    graph.add_edge("adopt", END)
    graph.add_edge("hold", END)
    return graph


def _condition(rule: str) -> str:
    try:
        return str(yaml.safe_load(rule)["detection"].get("condition", ""))
    except (yaml.YAMLError, KeyError, TypeError, AttributeError):
        return ""


def _details(
    deps: Deps, rule: str, evidence: Any, state: RoundState
) -> tuple[list[str], list[str]]:
    """`full`에서 더 돌려주는 것: 조건의 부분별 결과와, 수정안이 쓴 필드의 설명.

    둘째 값은 부분별 결과에서 나온 안내다(2판). 하나만 준다.
    """
    bench, case = deps.bench, deps.bench.case
    details: list[str] = []
    hints: list[str] = []
    target_sha = bench.target[1]
    wanted: list[tuple[str, tuple[str, int]]] = []
    if not evidence.target.detected and case.missed:
        wanted.append(
            (f"missed event {case.missed[0].record_id}", (target_sha, case.missed[0].record_id))
        )
    for index, attack in enumerate(evidence.earlier_attacks):
        if attack.detected_before and not attack.detected and index < len(case.earlier):
            events = case.earlier[index]
            if events:
                record = events[0].record_id
                title = f"the earlier event that is no longer detected (record_id {record})"
                wanted.append((title, (bench.seen[index][1], record)))
            break  # 하나만 보여 준다
    if wanted:
        found = breakdowns(
            rule, lambda text: bench.run(text, bench.visible), [k for _, k in wanted]
        )
        for title, key in wanted:
            if key in found:
                details.append(fb.breakdown_text(title, found[key]))
                hint = fb.group_hint(title, found[key])
                if hint and not hints:
                    hints.append(hint)
    # 수정안이 쓴 필드 가운데 첫 질문에 설명이 없던 것을 찾아 붙인다.
    try:
        used = detection_fields(yaml.safe_load(rule))
    except yaml.YAMLError:
        used = set()
    first = state["messages"][1]["content"]
    docs = [
        doc
        for doc in deps.knowledge.of("field")
        if doc.title in used and f"- {doc.title}: " not in first
    ]
    if docs:
        details.append(fb.field_text(docs))
    return details, hints
