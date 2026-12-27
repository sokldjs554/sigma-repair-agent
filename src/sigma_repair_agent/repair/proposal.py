"""수정안의 모양과, 실행 전에 하는 검사.

수정안을 만드는 방식(규칙 기반, 일반 RAG, 에이전트)은 모두 `Fixer`의 모양을 따른다. 수정안을
받아들일지는 여기서 정하지 않는다. 여기서는 "실행해 볼 자격이 있는가"만 본다.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import yaml

from sigma_repair_agent.verdict import Decision

# 수정안이 바꾸면 안 되는 것. 바뀌면 고친 것이 아니라 다른 룰이다.
FIXED_KEYS = ("id", "logsource")

# 수정안이 새로 조건에 쓸 수 있는 필드: 프로그램과 명령이 무엇인지를 말하는 필드.
# 장비 이름, 계정, 작업 폴더, 프로세스 번호, 기록 번호, 파일 해시 같은 필드는 한 문항의 모든
# 변형 로그에서 값이 같다. 그런 필드로 조건을 쓰면 공격이 아니라 녹화한 장비를 외우게 되고,
# 채점용 로그까지 전부 잡힌다. 그래서 수정하는 쪽에 보여 주지도 않고, 새로 쓰지도 못하게 한다.
# 원래 룰이 이미 쓰던 필드는 그대로 둘 수 있다.
REPAIR_FIELDS = frozenset(
    {
        "Image",
        "OriginalFileName",
        "CommandLine",
        "ParentImage",
        "ParentCommandLine",
        "Description",
        "Product",
        "Company",
        "IntegrityLevel",
    }
)


@dataclass(frozen=True)
class LogEvent:
    record_id: int
    fields: Mapping[str, str]


@dataclass(frozen=True)
class Citation:
    """수정의 근거로 든 것: 놓친 로그의 어느 이벤트, 어느 필드, 어느 값."""

    record_id: int
    field: str
    value: str


@dataclass(frozen=True)
class Step:
    """규칙 기반 수정의 한 단계. 원래 룰에 단계들을 차례로 적용하면 수정안이 나온다."""

    recipe: str
    params: tuple[tuple[str, str], ...] = ()

    def param(self, name: str) -> str:
        return dict(self.params)[name]


@dataclass(frozen=True)
class Proposal:
    rule: str  # 고친 룰 전체(YAML)
    diagnosis: str  # 왜 놓쳤고 무엇을 바꿨는지
    citations: tuple[Citation, ...]
    steps: tuple[Step, ...] = ()  # 규칙 기반 방식만 쓴다
    invalid: str = ""  # 출력이 정해진 형식이 아니었다면 그 이유. 있으면 실행하지 않는다


@dataclass(frozen=True)
class Attempt:
    """한 회차 안에서 낸 수정안 하나와 그 결과."""

    proposal: Proposal
    problems: tuple[str, ...]  # 실행 전 검사에서 걸린 것. 있으면 실행하지 않았다
    decision: Decision | None  # 실행했다면 판정


@dataclass(frozen=True)
class Case:
    """수정하는 쪽에 보여 주는 것 전부.

    이번 회차가 어떤 종류의 변형인지는 들어 있지 않다. 채점용 로그와 다른 사람의 녹화도 없다.
    """

    base_rule: str  # 아무것도 고치기 전의 룰
    rule: str  # 지금의 룰. 이 룰이 `missed`를 놓쳤다
    missed: tuple[LogEvent, ...]  # 놓친 로그에서 룰이 잡았어야 할 이벤트
    earlier: tuple[tuple[LogEvent, ...], ...] = ()  # 예전 공격 로그들의 같은 이벤트
    history: tuple[Proposal, ...] = field(default=())  # 이 문항에서 채택된 수정안들


class Fixer(Protocol):
    name: str

    def propose(self, case: Case, attempts: Sequence[Attempt]) -> Proposal | None:
        """다음 수정안을 낸다. 더 낼 것이 없으면 None이다."""
        ...


def _document(text: str) -> dict[str, Any] | None:
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return loaded if isinstance(loaded, dict) else None


def detection_fields(rule: dict[str, Any] | None) -> set[str]:
    """룰의 조건이 보는 필드 이름들."""
    found: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                nested = isinstance(value, dict) or (
                    isinstance(value, list) and any(isinstance(v, dict) for v in value)
                )
                if nested:
                    walk(value)
                else:
                    found.add(str(key).split("|", 1)[0])
        elif isinstance(node, list):
            for value in node:
                walk(value)

    detection = (rule or {}).get("detection")
    if isinstance(detection, dict):
        for name, selection in detection.items():
            if name not in ("condition", "timeframe"):
                walk(selection)
    return found


def visible_fields(base_rule: str) -> frozenset[str]:
    """수정하는 쪽에 보여 주는 필드: 수정에 쓸 수 있는 필드와 원래 룰이 쓰던 필드."""
    return REPAIR_FIELDS | detection_fields(_document(base_rule))


def check_proposal(proposal: Proposal, case: Case) -> list[str]:
    """실행하기 전에 걸러 낼 문제를 찾는다. 없으면 빈 목록이다.

    근거는 놓친 로그에 실제로 있어야 한다. 로그에 없는 값을 근거로 든 수정안은 실행하지
    않는다. 값이 있다는 것까지만 본다. 그 값이 수정의 이유로 타당한지는 실행 결과가 가린다.
    """
    if proposal.invalid:
        return [f"출력이 정해진 형식이 아니다: {proposal.invalid}"]
    problems: list[str] = []
    before, after = _document(case.rule), _document(proposal.rule)
    if after is None:
        problems.append("수정안이 YAML 문서가 아니다")
    elif before is not None:
        for key in FIXED_KEYS:
            if after.get(key) != before.get(key):
                problems.append(f"수정안이 룰의 {key}를 바꿨다")
        if after == before:
            problems.append("수정안이 지금의 룰과 같다")
        allowed = visible_fields(case.base_rule)
        for name in sorted(detection_fields(after) - allowed):
            problems.append(f"수정안이 쓸 수 없는 필드를 조건에 썼다: {name}")

    if not proposal.citations:
        problems.append("근거로 든 로그 값이 없다")
    events = {event.record_id: event for event in case.missed}
    for cite in proposal.citations:
        event = events.get(cite.record_id)
        if event is None:
            problems.append(f"근거의 이벤트 {cite.record_id}가 놓친 로그에 없다")
        elif cite.field not in event.fields:
            problems.append(f"근거의 필드 {cite.field}가 이벤트 {cite.record_id}에 없다")
        elif not cite.value or cite.value not in event.fields[cite.field]:
            problems.append(f"근거의 값이 이벤트 {cite.record_id}의 {cite.field}에 없다")
    return problems
