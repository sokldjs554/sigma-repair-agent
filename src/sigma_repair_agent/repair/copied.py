"""수정안이 놓친 이벤트의 값을 그대로 옮겨 적었는지 알아낸다.

놓친 이벤트만 보고 고치면 그 이벤트의 글자를 외운 수정이 나온다. 예를 들어 바뀐 파일 이름
`hostsvc.exe`를 조건에 그대로 더하면 그 로그는 잡지만, 이름을 다르게 바꾼 로그는 다시 놓친다.

방법: 수정안이 새로 더한 값 하나하나를 따로 떼어 룰로 만들고, 놓친 이벤트와 예전 공격의
이벤트에 돌린다. 놓친 이벤트에는 맞는데 예전 공격에는 하나도 맞지 않으면 옮겨 적은 값이다.
공격에서 변하지 않는 것(파일에 기록된 원래 이름, 따옴표가 끼어도 맞는 정규식)을 골랐다면 예전
공격에도 맞기 때문이다. 채점용 로그와 변형의 종류는 쓰지 않는다.

정규식은 한 번 더 본다(채택 기준 3판). 없어도 되는 부분을 모두 있어야 하는 것으로 바꿔 돌린다.
그때 놓친 이벤트에만 맞으면, 놓친 이벤트에서 본 차이를 본 자리에만 허용한 것이다. 이것도 옮겨
적은 값으로 친다. `/d"?e"?lete`가 그렇다.

새로 더한 예외도 본다. 예외는 룰이 잡는 범위를 줄인다. 그 값에 맞는 이벤트가 가진 로그 어디에도
없으면 무엇을 놓치게 되는지 확인하지 못한 것이므로 "알 수 없음"으로 남긴다.
"""

import re
from collections.abc import Callable, Iterator, Sequence, Set
from typing import Any

import yaml

from sigma_repair_agent.repair.condition import split_groups
from sigma_repair_agent.repair.optional import with_every_option
from sigma_repair_agent.sigma.runner import RunResult, Status
from sigma_repair_agent.verdict import ValueCheck

EventKey = tuple[str, int]  # (로그 파일의 해시, 기록 번호)
MAX_VALUES = 64  # 수정안 하나에서 따로 돌려 보는 값의 상한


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


def _values(detection: dict[str, Any], groups: Sequence[str]) -> list[tuple[str, Any]]:
    """고른 묶음들에 적힌 값들."""
    found: list[tuple[str, Any]] = []
    for name in groups:
        found += [entry for entry in _entries(detection[name]) if entry not in found]
    return found


def looked_for_fields(rule: str) -> set[str]:
    """찾는 쪽 조건이 보는 필드. 예외로만 쓰는 필드는 뺀다."""
    detection = yaml.safe_load(rule)["detection"]
    return {key.split("|", 1)[0] for key, _ in _values(detection, split_groups(detection)[0])}


def added_values(
    before: str,
    after: str,
    run: Callable[[str], RunResult],
    missed: Set[EventKey],
    earlier: Set[EventKey],
    ordinary: Sequence[Callable[[str], RunResult]] = (),
    check_options: bool = False,
) -> tuple[ValueCheck, ...]:
    """`before`에 없고 `after`에 있는 조건 값과, 그 값이 놓친 이벤트에서 옮겨 적은 것인지.

    `ordinary`는 룰을 정상 로그에 돌리는 함수들이다. 새로 더한 예외가 맞는 이벤트를 찾을 때 쓴다.
    `check_options`를 켜면 본 자리에만 허용한 정규식도 옮겨 적은 값으로 친다.
    """
    old, new = yaml.safe_load(before)["detection"], yaml.safe_load(after)
    (old_found, old_left_out), (found, left_out) = split_groups(old), split_groups(new["detection"])

    def alone(key: str, value: Any) -> str:
        probe = dict(new)
        probe["detection"] = {"probe": {key: value} if key else [value], "condition": "probe"}
        return str(yaml.safe_dump(probe, sort_keys=False, allow_unicode=True, width=1000))

    def copied(key: str, value: Any) -> bool | None:
        result = run(alone(key, value))
        if result.status is not Status.OK:
            return None
        hits = {(m.file_sha256, m.record_id) for m in result.matches}
        return bool(hits & missed) and not hits & earlier

    def looked_at(key: str, value: Any) -> ValueCheck:
        found = copied(key, value)
        if check_options and found is False and re.search(r"\|re\b", key):
            strict = with_every_option(str(value))
            if strict != value and copied(key, strict):
                return ValueCheck(key, str(value), True, seen_places_only=True)
        return ValueCheck(key, str(value), found)

    def exercised(key: str, value: Any) -> bool:
        results = (one(alone(key, value)) for one in (run, *ordinary))
        return any(r.status is Status.OK and r.matches for r in results)

    added: list[ValueCheck] = []
    known = _values(old, old_found)
    for key, value in [e for e in _values(new["detection"], found) if e not in known]:
        # 상한을 넘은 값은 돌려 보지 않았다고 남긴다.
        room = len(added) < MAX_VALUES
        added.append(looked_at(key, value) if room else ValueCheck(key, str(value), None))
    known = _values(old, old_left_out)
    for name in left_out:
        for key, value in [e for e in _values(new["detection"], [name]) if e not in known]:
            sure = len(added) < MAX_VALUES and exercised(key, value)
            label = f"{name} / {key}" if key else name
            added.append(ValueCheck(label, str(value), False if sure else None, exclusion=True))
    return tuple(added)
