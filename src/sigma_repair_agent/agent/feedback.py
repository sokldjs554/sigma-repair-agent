"""수정안을 검사하고 실행한 결과를, 모델에 돌려줄 글로 적는다.

돌려주는 것은 수정 과정에 보여 주는 자료로 잰 것뿐이다: 놓친 로그, 예전 공격 로그, 정상 로그.
채점용 로그와 다른 사람의 녹화에 관한 것은 어떤 형태로도 들어가지 않는다. 이번 회차가 어떤
종류의 변형인지도 적지 않는다(로그의 이름에 종류가 들어 있어서, 이름을 쓰지 않는다).

얼마나 돌려줄지는 세 단계다. 단계를 나눈 것은 무엇이 도움이 됐는지 따로 재기 위해서다.
- `none`: 채택되지 않았다는 것만 알린다. 같은 횟수를 묻되 결과는 알려 주지 않는 비교 대상이다.
- `outcome`: 검사와 실행의 결과를 알린다.
- `full`: 거기에 더해, 조건의 부분별 결과와 수정안이 쓴 필드의 설명을 준다.

글의 문장은 판으로 관리한다. 문장을 바꾸면 요청이 달라져, 예전에 받은 응답은 새 실행에 쓰이지
않는다. 예전 판의 글도 그대로 만들 수 있게 남겨 둔다. 그 판으로 받은 응답을 재생하기 위해서다.

- 1판: 결과만 알린다.
- 2판: 1판의 연습용 결과를 보고 한 번 다듬었다. 결과에 더해 "그래서 무엇을 고쳐야 하는지"를
  세 경우에 알린다(`group_hint`, `condition_hint`, `repeat_note`). 무엇을 왜 더했는지는
  docs/agent.md에 있다. 2판에서 고정한다.

채택 기준 2판(외운 값 보류)으로 돌리면 어느 값 때문에 보류됐는지도 한 줄로 알린다(`value_lines`).
글의 판과는 따로다. 그 검사를 켜지 않은 실행에서는 줄이 생기지 않아 글이 예전과 같다.
"""

from collections.abc import Sequence
from enum import StrEnum

from sigma_repair_agent.agent.probe import Breakdown, Part, render
from sigma_repair_agent.knowledge.store import Doc
from sigma_repair_agent.repair.proposal import LogEvent, Problem
from sigma_repair_agent.sigma.runner import RunResult, Status
from sigma_repair_agent.verdict import Evidence, ValueCheck

FEEDBACK_VERSIONS = (1, 2)
CURRENT_FEEDBACK = 2
REASON_CHARS = 300  # 실행기가 낸 오류 글을 이보다 길게 옮기지 않는다
VALUE_CHARS = 300  # 이벤트의 값을 이보다 길게 옮기지 않는다
SHOWN_VALUES = 4  # 옮겨 적은 값을 이보다 많이 늘어놓지 않는다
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
    return lines + value_lines(evidence.added_values) + lost_lines(evidence.lost_words)


def lost_lines(words: Sequence[str]) -> list[str]:
    """원래 찾던 조건을 잃어서 보류됐으면 어느 말인지 알린다."""
    if not words:
        return []
    listed = ", ".join(f"`{word[:VALUE_CHARS]}`" for word in words[:SHOWN_VALUES])
    return [
        f"- Conditions lost: the original rule needs {listed} in CommandLine. Your detection still "
        "matches the original event after the letters of that text are replaced with meaningless "
        "ones, so it no longer looks for it. A repair is adopted only when it still does."
    ]


def _listed(values: Sequence[ValueCheck]) -> str:
    shown = [
        f"`{v.key}: {v.value[:VALUE_CHARS]}`" if v.key else f"`{v.value[:VALUE_CHARS]}`"
        for v in values[:SHOWN_VALUES]
    ]
    rest = len(values) - len(shown)
    return ", ".join(shown) + (f" and {rest} more" if rest else "")


def value_lines(values: Sequence[ValueCheck]) -> list[str]:
    """새로 더한 값 때문에 보류됐으면 어느 값인지 알린다. 측정한 사실과 기준만 적는다.

    무엇으로 바꾸라는 말은 하지 않는다. 수정안 자신이 쓴 값만 나오므로 새로 알려 주는 값도 없다.
    """
    lines = []
    copied = [v for v in values if v.copied and not v.seen_places_only]
    if copied:
        lines.append(
            f"- Values you added: {_listed(copied)}: found in the missed events but in none of "
            "the earlier events. A repair is adopted only when it adds no such value."
        )
    seen = [v for v in values if v.copied and v.seen_places_only]
    if seen:
        lines.append(
            f"- Values you added: {_listed(seen)}: with every optional part present, this matches "
            "the missed events and none of the earlier events. It allows the difference only in "
            "the places where the missed events have it. A repair is adopted only when it adds "
            "no such value."
        )
    unknown = [v for v in values if v.copied is None and not v.exclusion]
    if unknown:
        lines.append(
            f"- Values you added: {_listed(unknown)}: could not be evaluated on their own. A "
            "repair is adopted only when every value it adds can be."
        )
    untested = [v for v in values if v.copied is None and v.exclusion]
    if untested:
        lines.append(
            f"- Exclusions you added: {_listed(untested)}: match no event in any of the logs, so "
            "their effect could not be checked. A repair is adopted only when every exclusion it "
            "adds matches something."
        )
    return lines


def breakdown_text(title: str, breakdown: Breakdown) -> str:
    return f"How each part of your detection evaluated on {title}:\n{render(breakdown)}"


def field_text(docs: Sequence[Doc]) -> str:
    lines = "\n".join(f"- {doc.title}: {doc.text}" for doc in docs)
    return f"Log fields your detection uses:\n{lines}"


def could_not_run(evidence: Evidence) -> bool:
    return evidence.target.status in (Status.INVALID_RULE, Status.UNSUPPORTED)


def condition_hint(condition: str) -> str | None:
    """[2판] 실행기가 읽지 못한 룰의 `condition`에 필드나 수식어가 있으면, 쓸 수 있는 것을 알린다.

    1판에서 모델은 "또는으로 바꿔야 한다"고 진단하고도 `selection or (OriginalFileName|contains)`
    처럼 썼다. 실행기의 오류 글("pipe syntax ... deprecated")은 무엇을 고칠지 알려 주지 못했다.
    """
    if "|" not in condition:
        return None
    return (
        f"Your condition is `{condition}`. A condition may contain only the names of the groups "
        "defined under `detection`, the words `and`, `or`, `not`, parentheses, and "
        "`1 of <prefix>*` or `all of <prefix>*`. A field with a modifier, such as "
        "`Image|endswith`, belongs inside a group, never in the condition. To accept an "
        "alternative, define another group that holds it and name that group in the condition."
    )


def group_hint(title: str, breakdown: Breakdown) -> str | None:
    """[2판] 묶음은 맞지 않았는데 그 안의 조건 일부는 맞았을 때, 묶음 안은 "그리고"라는 것을 알린다.

    1판에서 가장 흔한 실패가 이것이었다: 대신 쓸 조건을 같은 묶음에 더해 놓고, 묶음이 왜 맞지
    않는지 모른 채 같은 답을 되풀이했다. 수정안 자신의 평가 결과에서만 만든다.
    """

    def find(parts: Sequence[Part]) -> Part | None:
        for part in parts:
            if part.matched is not False or not part.parts:
                continue  # 맞은 묶음의 안은 보지 않는다
            inner = [p.matched for p in part.parts]
            if not any(p.parts for p in part.parts) and True in inner and False in inner:
                return part
            found = find(part.parts)
            if found is not None:
                return found
        return None

    group = find(breakdown.parts)
    if group is None:
        return None
    hit = ", ".join(f"`{p.label}`" for p in group.parts if p.matched)
    miss = ", ".join(f"`{p.label}`" for p in group.parts if p.matched is False)
    return (
        f"On {title}: in `{group.label}`, {hit} matched but {miss} did not. All entries of one "
        "group must match the same event: they are joined by AND, so the group did not match. "
        "If the event should be detected when only some of these entries match, do not keep "
        "them in one group. Put the alternative in a second group, repeat in it the other "
        "entries that must still hold, and join the two groups with `or` in the condition, "
        f"for example `({group.label} or {group.label}_alt)`. A group written as a list of "
        "maps works the same way: each list item is one alternative."
    )


def repeat_note(number: int, was_run: bool) -> str:
    """[2판] 앞에서 낸 것과 같은 조건을 또 냈을 때. 1판에서는 놓친 15회차 가운데 12회차가 이랬다."""
    done = "It was already run, so its result is the same" if was_run else "It failed the same way"
    return (
        f"Your last answer has exactly the same detection as your answer {number}. {done}. "
        "Sending it again cannot help: change the part of the detection that did not match."
    )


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
    repeat: str = "",
    hints: Sequence[str] = (),
) -> str:
    """방금 낸 수정안에 대해 돌려줄 글 전체.

    `details`는 `full`에서만 붙는 것(부분별 결과, 필드 설명), `older`는 그 앞의 수정안들을 한 줄씩
    줄인 것이다. `repeat`와 `hints`는 2판에서만 온다. 1판에서는 비어 있어 글이 예전과 같다.
    """
    if level is Level.NONE:
        return BLIND
    parts: list[str] = []
    if older:
        numbered = "\n".join(f"- Answer {n}: {line}" for n, line in enumerate(older, start=1))
        parts.append(f"Your earlier answers in this conversation:\n{numbered}")
    if repeat:
        parts.append(repeat)
    if problems:
        parts.append(
            "Your last answer failed a check, so its detection was not run:\n"
            + "\n".join(problem_lines(problems))
        )
    else:
        parts.append("Your last answer was run. Result:\n" + "\n".join(outcome))
        if level is Level.FULL:
            parts.extend(details)
        parts.extend(hints)
    parts.append(AGAIN)
    return "\n\n".join(parts)
