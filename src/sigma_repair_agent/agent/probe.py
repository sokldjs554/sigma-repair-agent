"""수정안의 조건이 이벤트 하나에서 부분별로 어떻게 평가됐는지 알아낸다.

"놓친 이벤트를 여전히 못 잡는다"만으로는 어디가 틀렸는지 알 수 없다. 조건 묶음 하나하나를,
그리고 묶음 안의 조건 하나하나를 따로 떼어 같은 로그에 돌려 본다. 수정 과정에 보여 주는
로그만 쓴다.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

import yaml

from sigma_repair_agent.sigma.runner import RunResult, Status

MAX_RUNS = 48  # 수정안 하나에 따로 돌려 보는 부분의 상한. 넘으면 묶음 단위까지만 본다
NOT_PARTS = ("condition", "timeframe")

EventKey = tuple[str, int]  # (로그 파일의 해시, 기록 번호)


@dataclass(frozen=True)
class Part:
    label: str  # 조건 묶음의 이름, 또는 묶음 안의 `필드|수식어`
    matched: bool | None  # None이면 그 부분만 따로 돌릴 수 없었다
    parts: tuple["Part", ...] = ()


@dataclass(frozen=True)
class Breakdown:
    """이벤트 하나에서 수정안이 어떻게 평가됐는가."""

    matched: bool  # 조건 전체
    condition: str
    parts: tuple[Part, ...]


def _matched(result: RunResult) -> set[EventKey] | None:
    if result.status is not Status.OK:
        return None
    return {(m.file_sha256, m.record_id) for m in result.matches if m.record_id is not None}


def breakdowns(
    rule_yaml: str, run: Callable[[str], RunResult], events: Sequence[EventKey]
) -> dict[EventKey, Breakdown]:
    """`events` 하나하나에 대해 수정안의 부분별 결과를 돌려준다. 실행되지 않는 룰이면 비어 있다."""
    try:
        rule = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return {}
    detection = rule.get("detection") if isinstance(rule, dict) else None
    whole = _matched(run(rule_yaml))
    if not isinstance(detection, dict) or whole is None:
        return {}
    budget = [MAX_RUNS]

    def alone(selection: Any) -> set[EventKey] | None:
        """부분 하나만 조건으로 삼은 룰을 돌린다."""
        if budget[0] <= 0:
            return None
        budget[0] -= 1
        probe = dict(rule)
        probe["detection"] = {"probe": selection, "condition": "probe"}
        return _matched(run(yaml.safe_dump(probe, sort_keys=False, allow_unicode=True, width=1000)))

    Found = tuple[str, set[EventKey] | None, tuple[Any, ...]]

    def entries(selection: Any) -> tuple[Found, ...]:
        if isinstance(selection, dict) and len(selection) > 1:
            return tuple((str(key), alone({key: value}), ()) for key, value in selection.items())
        if isinstance(selection, list) and all(isinstance(v, dict) for v in selection):
            return tuple(
                (f"alternative {index + 1}", alone(option), entries(option))
                for index, option in enumerate(selection)
            )
        return ()

    found: list[Found] = []
    for name in detection:
        if name not in NOT_PARTS:
            hits = alone(detection[name])  # 묶음 단위를 먼저 돌린다. 상한에 닿아도 이것은 남는다
            found.append((str(name), hits, ()))
    found = [(name, hits, entries(detection[name])) for name, hits, _ in found]

    def part(node: Found, key: EventKey) -> Part:
        label, hits, inner = node
        return Part(
            label, None if hits is None else key in hits, tuple(part(n, key) for n in inner)
        )

    condition = str(detection.get("condition", ""))
    return {
        key: Breakdown(key in whole, condition, tuple(part(node, key) for node in found))
        for key in events
    }


def render(breakdown: Breakdown) -> str:
    """모델에 돌려줄 글로 적는다."""

    def word(matched: bool | None) -> str:
        return "not evaluated" if matched is None else ("match" if matched else "no match")

    lines: list[str] = []

    def walk(parts: Sequence[Part], depth: int) -> None:
        for p in parts:
            lines.append(f"{'  ' * depth}- {p.label}: {word(p.matched)}")
            walk(p.parts, depth + 1)

    walk(breakdown.parts, 0)
    lines.append(f"- condition `{breakdown.condition}`: {word(breakdown.matched)}")
    return "\n".join(lines)
