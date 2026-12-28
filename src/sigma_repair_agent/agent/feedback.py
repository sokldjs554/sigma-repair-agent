"""수정안을 검사하고 실행한 결과를, 모델에 돌려줄 글로 적는다.

돌려주는 것은 수정 과정에 보여 주는 자료로 잰 것뿐이다: 놓친 로그, 예전 공격 로그, 정상 로그.
채점용 로그와 다른 사람의 녹화에 관한 것은 어떤 형태로도 들어가지 않는다. 이번 회차가 어떤
종류의 변형인지도 적지 않는다(로그의 이름에 종류가 들어 있어서, 이름을 쓰지 않는다).

얼마나 돌려줄지는 세 단계다. 단계를 나눈 것은 무엇이 도움이 됐는지 따로 재기 위해서다.
- `none`: 채택되지 않았다는 것만 알린다. 같은 횟수를 묻되 결과는 알려 주지 않는 비교 대상이다.
- `outcome`: 검사와 실행의 결과를 알린다.
- `full`: 거기에 더해, 조건의 부분별 결과와 수정안이 쓴 필드의 설명을 준다.

글의 문장은 판(`FEEDBACK_VERSION`)으로 관리한다. 문장을 바꾸면 요청이 달라져, 예전에 받은
응답은 새 실행에 쓰이지 않는다.
"""

from collections.abc import Sequence
from enum import StrEnum

from sigma_repair_agent.agent.probe import Breakdown, render
from sigma_repair_agent.knowledge.store import Doc
from sigma_repair_agent.repair.proposal import LogEvent, Problem
from sigma_repair_agent.sigma.runner import RunResult, Status
from sigma_repair_agent.verdict import Evidence

FEEDBACK_VERSION = 1
REASON_CHARS = 300  # 실행기가 낸 오류 글을 이보다 길게 옮기지 않는다
VALUE_CHARS = 300  # 이벤트의 값을 이보다 길게 옮기지 않는다
SHOWN_FIELDS = ("Image", "OriginalFileName", "CommandLine")


class Level(StrEnum):
    NONE = "none"
    OUTCOME = "outcome"
    FULL = "full"


AGAIN = "Write a corrected answer in the same format as before."
BLIND = "The repair was not adopted. Write a different answer in the same format as before."


def _event(event: LogEvent) -> str:
    shown = [
        f"{name}: {event.fields[name][:VALUE_CHARS]}"
        for name in SHOWN_FIELDS
        if name in event.fields
    ]
    return f"record_id {event.record_id} ({'; '.join(shown)})"


def problem_lines(problems: Sequence[Problem]) -> list[str]:
    return [f"- {problem.en}" for problem in problems]


def outcome_lines(
    evidence: Evidence, result: RunResult, earlier: Sequence[Sequence[LogEvent]]
) -> list[str]:
    """실행 결과를 한 줄씩 적는다. `earlier`는 예전 공격 로그의 이벤트다(`evidence`와 같은 순서)."""
    target = evidence.target
    if target.status in (Status.INVALID_RULE, Status.UNSUPPORTED):
        return [f"- The detection could not be run: {result.reason[:REASON_CHARS]}"]
    if target.status is not Status.OK:
        why = f"{target.status.value}: {result.reason[:REASON_CHARS]}"
        return [f"- The detection could not be evaluated on the logs ({why})."]
    lines = [
        "- Missed events: detected." if target.detected else "- Missed events: still not detected."
    ]
    kept = [a for a in evidence.earlier_attacks if a.detected_before]
    lost = [
        index
        for index, a in enumerate(evidence.earlier_attacks)
        if a.detected_before and not a.detected
    ]
    if kept and not lost:
        lines.append("- Events the rule detected before: all still detected.")
    for index in lost:
        events = earlier[index] if index < len(earlier) else ()
        what = _event(events[0]) if events else "an earlier event"
        lines.append(f"- Events the rule detected before: no longer detected: {what}.")
    measured = [b for b in evidence.benign if b.status is Status.OK]
    added = {b.name: b.hits - (b.hits_before or 0) for b in measured}
    if any(n > 0 for n in added.values()):
        sets = ", ".join(f"{name}: {n}" for name, n in added.items())
        lines.append(
            "- Ordinary activity: the detection matches events in logs of ordinary activity that "
            f"the rule you were given does not match ({sets}). A repair is adopted only when it "
            "adds none."
        )
    elif measured:
        lines.append("- Ordinary activity: no new matches.")
    for b in evidence.benign:
        if b.status is not Status.OK:
            lines.append(f"- Ordinary activity: log set {b.name} could not be evaluated.")
    return lines


def breakdown_text(title: str, breakdown: Breakdown) -> str:
    return f"How each part of your detection evaluated on {title}:\n{render(breakdown)}"


def field_text(docs: Sequence[Doc]) -> str:
    lines = "\n".join(f"- {doc.title}: {doc.text}" for doc in docs)
    return f"Log fields your detection uses:\n{lines}"


def summary(problems: Sequence[Problem], outcome: Sequence[str]) -> str:
    """지난 수정안 하나를 한 줄로 줄인다. 가장 최근 것만 전부 보여 주고, 그 앞은 이 줄로 남긴다."""
    if problems:
        return "not run: " + " ".join(problem.en for problem in problems)[:REASON_CHARS]
    return "run: " + " ".join(line.removeprefix("- ") for line in outcome)[: REASON_CHARS * 2]


def compose(
    level: Level,
    *,
    problems: Sequence[Problem] = (),
    outcome: Sequence[str] = (),
    details: Sequence[str] = (),
    older: Sequence[str] = (),
) -> str:
    """방금 낸 수정안에 대해 돌려줄 글 전체.

    `details`는 `full`에서만 붙는 것(부분별 결과, 필드 설명), `older`는 그 앞의 수정안들을 한 줄씩
    줄인 것이다.
    """
    if level is Level.NONE:
        return BLIND
    parts: list[str] = []
    if older:
        numbered = "\n".join(f"- Answer {n}: {line}" for n, line in enumerate(older, start=1))
        parts.append(f"Your earlier answers in this conversation:\n{numbered}")
    if problems:
        parts.append(
            "Your last answer failed a check, so its detection was not run:\n"
            + "\n".join(problem_lines(problems))
        )
    else:
        parts.append("Your last answer was run. Result:\n" + "\n".join(outcome))
        if level is Level.FULL:
            parts.extend(details)
    parts.append(AGAIN)
    return "\n\n".join(parts)
