"""수정안이 놓친 이벤트의 값을 그대로 옮겨 적었는지 알아낸다.

놓친 이벤트만 보고 고치면 그 이벤트의 글자를 외운 수정이 나온다. 예를 들어 바뀐 파일 이름
`hostsvc.exe`를 조건에 그대로 더하면 그 로그는 잡지만, 이름을 다르게 바꾼 로그는 다시 놓친다.

방법: 수정안이 새로 더한 값 하나하나를 따로 떼어 룰로 만들고, 놓친 이벤트와 예전 공격의
이벤트에 돌린다. 놓친 이벤트에는 맞는데 예전 공격에는 하나도 맞지 않으면 옮겨 적은 값이다.
공격에서 변하지 않는 것(파일에 기록된 원래 이름, 따옴표가 끼어도 맞는 정규식)을 골랐다면 예전
공격에도 맞기 때문이다. 채점용 로그와 변형의 종류는 쓰지 않는다.
"""

import re
from collections.abc import Callable, Iterator, Set
from dataclasses import dataclass
from typing import Any

import yaml

from sigma_repair_agent.sigma.runner import RunResult, Status

EventKey = tuple[str, int]  # (로그 파일의 해시, 기록 번호)
MAX_VALUES = 64  # 수정안 하나에서 따로 돌려 보는 값의 상한


@dataclass(frozen=True)
class Added:
    """수정안이 새로 더한 조건 값 하나."""

    key: str  # `필드|수식어`. 필드 없이 쓴 값이면 비어 있다
    value: str
    copied: bool | None  # None이면 이 값만 따로 돌릴 수 없었다


def _branches(pattern: str) -> list[str]:
    """정규식을 맨 바깥의 `|`에서 나눈다. 갈래 하나만 옮겨 적은 것도 찾기 위해서다."""
    parts, depth, in_class, start, i = [], 0, False, 0, 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            i += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif char == "|" and depth == 0:
            parts.append(pattern[start:i])
            start = i + 1
        i += 1
    return [part for part in [*parts, pattern[start:]] if part]


def _entries(body: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(body, dict):
        for key, value in body.items():
            # `all`은 값 여러 개를 묶는 말이라 값 하나를 떼어 볼 때는 뺀다.
            name = "|".join(part for part in str(key).split("|") if part != "all")
            for one in value if isinstance(value, list) else [value]:
                if re.search(r"\|re\b", name) and isinstance(one, str):
                    yield from ((name, branch) for branch in _branches(one))
                else:
                    yield name, one
    elif isinstance(body, list):
        for one in body:
            if isinstance(one, dict | list):
                yield from _entries(one)
            else:
                yield "", one


def _values(detection: dict[str, Any]) -> list[tuple[str, Any]]:
    """탐지 쪽 조건의 값들. 예외로 빼는 묶음(filter)은 보지 않는다."""
    found: list[tuple[str, Any]] = []
    for name, body in detection.items():
        if name in ("condition", "timeframe") or str(name).lower().startswith("filter"):
            continue
        found += [entry for entry in _entries(body) if entry not in found]
    return found


def added_values(
    before: str,
    after: str,
    run: Callable[[str], RunResult],
    missed: Set[EventKey],
    earlier: Set[EventKey],
) -> tuple[Added, ...]:
    """`before`에 없고 `after`에 있는 조건 값과, 그 값이 놓친 이벤트에서 옮겨 적은 것인지."""
    old, new = yaml.safe_load(before), yaml.safe_load(after)
    known = _values(old["detection"])
    added: list[Added] = []
    for key, value in [entry for entry in _values(new["detection"]) if entry not in known]:
        if len(added) >= MAX_VALUES:
            break
        probe = dict(new)
        probe["detection"] = {"probe": {key: value} if key else [value], "condition": "probe"}
        result = run(yaml.safe_dump(probe, sort_keys=False, allow_unicode=True, width=1000))
        copied: bool | None = None
        if result.status is Status.OK:
            hits = {(m.file_sha256, m.record_id) for m in result.matches}
            copied = bool(hits & missed) and not hits & earlier
        added.append(Added(key, str(value), copied))
    return tuple(added)
