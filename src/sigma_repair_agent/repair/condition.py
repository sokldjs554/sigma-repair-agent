"""조건식을 읽어, 어느 묶음이 찾는 쪽이고 어느 묶음이 예외로 빼는 쪽인지 가른다.

묶음의 이름(`filter…`)은 관례일 뿐이라 믿지 않는다. 조건식에서 `not`이 걸리는지를 본다.
"""

import re
from collections.abc import Iterable, Mapping
from fnmatch import fnmatchcase
from typing import Any

NOT_GROUPS = ("condition", "timeframe")
_TOKEN = re.compile(r"[()]|[^\s()]+")


def _names(word: str, groups: Iterable[str]) -> list[str]:
    if word == "them":
        return [name for name in groups if not name.startswith("_")]
    return [name for name in groups if fnmatchcase(name, word)]


def _signs(condition: str, groups: list[str]) -> dict[str, set[bool]]:
    """묶음 이름 → 그 묶음이 쓰인 방향. True는 찾는 쪽, False는 `not`이 걸린 쪽이다."""
    found: dict[str, set[bool]] = {}
    outer: list[bool] = []  # 괄호가 열릴 때마다 바깥의 방향을 쌓는다
    sign = now = True  # sign: 지금 괄호의 방향, now: 바로 다음 것의 방향
    for token in _TOKEN.findall(condition):
        word = token.lower()
        if word == "(":
            outer.append(sign)
            sign = now
        elif word == ")":
            sign = now = outer.pop() if outer else True
        elif word == "not":
            now = not now
        elif word in ("and", "or"):
            now = sign
        elif word in ("1", "any", "all", "of"):
            continue
        else:
            for name in _names(token, groups):
                found.setdefault(name, set()).add(now)
            now = sign
    return found


def split_groups(detection: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """(찾는 쪽 묶음, 예외로만 쓰는 묶음). 양쪽에 다 쓰였으면 찾는 쪽이다."""
    groups = [str(name) for name in detection if name not in NOT_GROUPS]
    condition = detection.get("condition", "")
    signs: dict[str, set[bool]] = {}
    for one in condition if isinstance(condition, list) else [condition]:
        for name, seen in _signs(str(one), groups).items():
            signs.setdefault(name, set()).update(seen)
    looked_for = [name for name in groups if True in signs.get(name, ())]
    return looked_for, [name for name in groups if signs.get(name) == {False}]
