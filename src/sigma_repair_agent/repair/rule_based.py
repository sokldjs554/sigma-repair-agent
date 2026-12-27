"""비교 대상 1: LLM 없이 정해진 규칙으로 룰을 고친다.

두 가지로 이루어진다.

- 변형 종류별 수정 규칙. "이런 변형에는 이렇게 고친다"를 사람이 미리 적어 둔 것이다. 종류
  이름표가 붙어 있어 하나씩 뺄 수 있다. 어떤 종류를 "알려 주지 않은" 조건에서는 그 종류의
  규칙을 빼고 돌린다.
- 마지막 수단. 놓친 이벤트의 값을 그대로 조건에 더한다. 어떤 변형에도 쓸 수 있지만 그
  이벤트 하나만 잡는다.

규칙은 연습용 문항에서 사람이 쓴 룰이 놓친 사례를 보고 만들었다. 연습용에 놓친 사례가 없는
종류(옵션 이름 줄여 쓰기, 경로 표기, 옵션 순서)에는 규칙이 없다.

수정안은 "원래 룰 + 지금까지 적용한 단계들"로 다시 만든다. 그래서 한 문항에서 여러 종류를
차례로 고쳐도 서로 겹쳐 쓸 수 있다.
"""

import copy
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any

import yaml

from sigma_repair_agent.repair.proposal import Attempt, Case, Citation, LogEvent, Proposal, Step

# 명령줄 조건 가운데 정규식으로 바꿔 쓸 수 있는 것
_TEXT_MODIFIERS = {"contains", "all", "startswith", "endswith", "windash"}
_IMAGE_PATH_KEYS = ("Image", "Image|contains", "Image|startswith")
_WINDASH = "[-/\u2013\u2014\u2015]"  # Sigma의 windash가 서로 바꿔 보는 문자
_OPTION_START = re.compile(r"\B[-/]\b")  # 옵션을 여는 문자의 자리(windash와 같은 기준)
_QUOTED_INSIDE = re.compile(r'\S*\w"\w\S*')


def _values(value: Any) -> list[str]:
    return [str(v) for v in (value if isinstance(value, list) else [value]) if v is not None]


def _name(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def _selections(detection: dict[str, Any]) -> Iterable[str]:
    """탐지 쪽 조건의 이름. 예외로 빼는 조건(filter)은 건드리지 않는다."""
    for name, body in detection.items():
        if name in ("condition", "timeframe") or name.lower().startswith("filter"):
            continue
        if isinstance(body, dict) or (
            isinstance(body, list) and all(isinstance(m, dict) for m in body)
        ):
            yield name


def _maps(body: Any) -> list[dict[str, Any]]:
    return list(body) if isinstance(body, list) else [body]


def _expand(detection: dict[str, Any], alternative: Callable[[dict[str, Any]], Any]) -> bool:
    """조건 묶음마다 `alternative`가 돌려준 다른 형태를 "또는"으로 덧붙인다."""
    changed = False
    for name in list(_selections(detection)):
        out: list[dict[str, Any]] = []
        for item in _maps(detection[name]):
            out.append(item)
            extra = alternative(item)
            if extra is not None and extra not in out:
                out.append(extra)
                changed = True
        detection[name] = out if len(out) > 1 else out[0]
    return changed


# --- 단계를 룰에 적용하는 부분 ---------------------------------------------------------------


def _apply_rename(detection: dict[str, Any], original_name: str) -> bool:
    """파일 이름으로 고른 조건에, 파일에 기록된 원래 이름으로 고르는 형태를 더한다."""

    def alternative(item: dict[str, Any]) -> dict[str, Any] | None:
        names = [_name(v).lower() for v in _values(item.get("Image|endswith"))]
        if original_name.lower() not in names:
            return None
        rest = {k: v for k, v in item.items() if k != "Image|endswith"}
        return {"OriginalFileName": original_name, **rest}

    return _expand(detection, alternative)


def _apply_relocate(detection: dict[str, Any], original_name: str) -> bool:
    """폴더로 고른 조건에, 폴더 대신 원래 이름으로 고르는 형태를 더한다."""

    def alternative(item: dict[str, Any]) -> dict[str, Any] | None:
        if not any(key in item for key in _IMAGE_PATH_KEYS):
            return None
        rest = {k: v for k, v in item.items() if k not in _IMAGE_PATH_KEYS}
        return {"OriginalFileName": original_name, **rest}

    return _expand(detection, alternative)


def _pattern(value: str, modifiers: Sequence[str], *, quotes: bool, dashes: str | None) -> str:
    """Sigma의 문자열 조건 하나를 같은 뜻의 정규식으로 옮긴다.

    quotes: 글자 사이에 따옴표가 끼어도 맞게 한다.
    dashes: 옵션을 여는 문자 자리에 이 문자들도 받는다.
    """
    starts = {m.start() for m in _OPTION_START.finditer(value)}
    accept = dashes if dashes is not None else (_WINDASH if "windash" in modifiers else None)
    parts: list[str] = []
    i = 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            parts.append(re.escape(value[i + 1]))
            i += 2
            continue
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        elif accept is not None and i in starts:
            parts.append(accept)
        else:
            parts.append(re.escape(char))
        i += 1
    gap = '"*' if quotes else ""
    body = gap.join(parts)
    if "startswith" in modifiers:
        body = "^" + gap + body
    if "endswith" in modifiers:
        body = body + gap + "$"
    return "(?is)" + body


def _dash_class(extra: str) -> str:
    """옵션을 여는 문자로 받을 것: `-`, `/`, 유니코드의 줄표 전부, 그리고 로그에서 본 문자."""
    seen = "".join(re.escape(c) for c in dict.fromkeys(extra) if c not in "-/")
    return r"[-/\p{Pd}" + seen + "]"


def _apply_command_line(detection: dict[str, Any], *, quotes: bool, dashes: str | None) -> bool:
    changed = False
    for name in list(_selections(detection)):
        rewritten = []
        for item in _maps(detection[name]):
            new: dict[str, Any] = {}
            for key, value in item.items():
                field, *modifiers = key.split("|")
                target = "CommandLine|re|all" if "all" in modifiers else "CommandLine|re"
                usable = (
                    field == "CommandLine"
                    and modifiers
                    and set(modifiers) <= _TEXT_MODIFIERS
                    and value is not None
                    and target not in item
                    and target not in new
                )
                if not usable:
                    new[key] = value
                    continue
                patterns = [
                    _pattern(v, modifiers, quotes=quotes, dashes=dashes) for v in _values(value)
                ]
                new[target] = patterns if len(patterns) > 1 else patterns[0]
                changed = True
            rewritten.append(new)
        detection[name] = rewritten if isinstance(detection[name], list) else rewritten[0]
    return changed


def _apply_exact(detection: dict[str, Any], image: str, command_line: str) -> bool:
    condition = detection.get("condition")
    if not isinstance(condition, str) or re.search(r"\bthem\b", condition):
        return False  # "all of them"은 새로 더한 조건까지 요구하게 된다
    index = 1
    while f"repair_exact_{index}" in detection:
        index += 1
    name = f"repair_exact_{index}"
    detection[name] = {
        "Image|endswith": "\\" + image,
        "CommandLine|re": "^" + re.escape(command_line) + "$",
    }
    detection["condition"] = f"({condition}) or {name}"
    return True


def build(base_rule: str, steps: Sequence[Step]) -> str | None:
    """원래 룰에 단계들을 적용한 룰을 돌려준다. 적용할 곳이 없는 단계가 있으면 None이다."""
    rule = yaml.safe_load(base_rule)
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        return None
    detection = copy.deepcopy(rule["detection"])
    recipes = [step.recipe for step in steps]
    # 구조를 바꾸는 단계를 먼저, 명령줄 조건을 정규식으로 옮기는 단계를 다음에 적용한다.
    for step in steps:
        if step.recipe == "rename" and not _apply_rename(detection, step.param("name")):
            return None
        if step.recipe == "relocate" and not _apply_relocate(detection, step.param("name")):
            return None
    quotes = "quote_insert" in recipes
    seen = "".join(step.param("chars") for step in steps if step.recipe == "option_char")
    dashes = _dash_class(seen) if "option_char" in recipes else None
    if (quotes or dashes) and not _apply_command_line(detection, quotes=quotes, dashes=dashes):
        return None
    for step in steps:
        if step.recipe == "exact" and not _apply_exact(
            detection, step.param("image"), step.param("command_line")
        ):
            return None
    return yaml.safe_dump(
        {**rule, "detection": detection}, sort_keys=False, allow_unicode=True, width=10**6
    )


# --- 놓친 이벤트를 보고 어떤 단계를 낼지 정하는 부분 -------------------------------------------

Suggestion = tuple[Step, str, tuple[Citation, ...]]


def _suggest_rename(event: LogEvent, rule: dict[str, Any]) -> Suggestion | None:
    image, original = event.fields.get("Image"), event.fields.get("OriginalFileName")
    if not image or not original or _name(image).lower() == original.lower():
        return None
    return (
        Step("rename", (("name", original),)),
        "실행 파일의 이름이 바뀌어 파일 이름 조건이 맞지 않는다."
        " 파일에 기록된 원래 이름(OriginalFileName)으로도 고르게 한다.",
        (
            Citation(event.record_id, "OriginalFileName", original),
            Citation(event.record_id, "Image", _name(image)),
        ),
    )


def _suggest_relocate(event: LogEvent, rule: dict[str, Any]) -> Suggestion | None:
    image, original = event.fields.get("Image"), event.fields.get("OriginalFileName")
    if not image or not original or _name(image).lower() != original.lower():
        return None
    return (
        Step("relocate", (("name", original),)),
        "실행 파일이 다른 폴더에서 실행돼 폴더 조건이 맞지 않는다."
        " 폴더 대신 원래 이름(OriginalFileName)으로도 고르게 한다.",
        (
            Citation(event.record_id, "Image", image),
            Citation(event.record_id, "OriginalFileName", original),
        ),
    )


def _suggest_option_char(event: LogEvent, rule: dict[str, Any]) -> Suggestion | None:
    """룰이 찾는 옵션이, 여는 문자만 다른 채로 명령줄에 있는지 본다."""
    command = event.fields.get("CommandLine")
    if not command:
        return None
    detection = rule["detection"]
    for name in _selections(detection):
        for item in _maps(detection[name]):
            for key, value in item.items():
                field, *modifiers = key.split("|")
                if field != "CommandLine" or not set(modifiers) <= _TEXT_MODIFIERS:
                    continue
                for wanted in _values(value):
                    starts = [m.start() for m in _OPTION_START.finditer(wanted)]
                    if not starts or wanted.lower() in command.lower():
                        continue
                    loose = "".join(
                        r"([^\w\s])" if i in starts else re.escape(c) for i, c in enumerate(wanted)
                    )
                    found = re.search(loose, command, re.IGNORECASE)
                    if found is None:
                        continue
                    chars = "".join(c for c in found.groups() if c not in "-/")
                    if not chars:
                        continue
                    return (
                        Step("option_char", (("chars", chars),)),
                        f"옵션 {wanted.strip()!r}가 다른 문자로 시작하는 형태로 쓰였다."
                        " 옵션을 여는 문자로 줄표 종류와 로그에서 본 문자를 받게 한다.",
                        (Citation(event.record_id, "CommandLine", found.group(0)),),
                    )
    return None


def _suggest_quote(event: LogEvent, rule: dict[str, Any]) -> Suggestion | None:
    command = event.fields.get("CommandLine")
    found = _QUOTED_INSIDE.search(command) if command else None
    if found is None:
        return None
    return (
        Step("quote_insert"),
        "인자 안에 따옴표가 끼어 있어 글자 비교가 맞지 않는다."
        " 명령줄 조건을 글자 사이의 따옴표를 무시하는 정규식으로 바꾼다.",
        (Citation(event.record_id, "CommandLine", found.group(0)),),
    )


def _suggest_exact(event: LogEvent, rule: dict[str, Any]) -> Suggestion | None:
    image, command = event.fields.get("Image"), event.fields.get("CommandLine")
    if not image or not command:
        return None
    return (
        Step("exact", (("image", _name(image)), ("command_line", command))),
        "알고 있는 수정 규칙으로는 고치지 못했다. 놓친 이벤트의 실행 파일 이름과 명령줄을"
        " 그대로 조건에 더한다.",
        (
            Citation(event.record_id, "CommandLine", command),
            Citation(event.record_id, "Image", _name(image)),
        ),
    )


# 변형 종류 → 그 종류에 대해 알려 준 수정 규칙. 적힌 순서대로 시도한다.
RECIPES: dict[str, Callable[[LogEvent, dict[str, Any]], Suggestion | None]] = {
    "rename": _suggest_rename,
    "relocate": _suggest_relocate,
    "option_char": _suggest_option_char,
    "quote_insert": _suggest_quote,
}


class RuleBasedFixer:
    """정해진 규칙을 차례로 내놓는다. `withheld`에 적힌 종류의 규칙은 쓰지 않는다."""

    def __init__(self, withheld: Iterable[str] = ()) -> None:
        self.withheld = frozenset(withheld)
        unknown = self.withheld - set(RECIPES)
        self.name = "rule_based" + "".join(f"-{kind}" for kind in sorted(self.withheld))
        # 규칙이 없는 종류를 숨기는 것은 아무것도 바꾸지 않는다. 그래도 막지는 않는다.
        self.without_recipe = frozenset(unknown)

    def propose(self, case: Case, attempts: Sequence[Attempt]) -> Proposal | None:
        base = yaml.safe_load(case.base_rule)
        if not isinstance(base, dict) or not isinstance(base.get("detection"), dict):
            return None
        applied = case.history[-1].steps if case.history else ()
        tried = {attempt.proposal.steps for attempt in attempts}
        suggesters = [fn for kind, fn in RECIPES.items() if kind not in self.withheld]
        for suggest in [*suggesters, _suggest_exact]:
            for event in case.missed:
                suggestion = suggest(event, base)
                if suggestion is None:
                    continue
                step, diagnosis, citations = suggestion
                # 같은 종류의 단계는 하나만 둔다. 옵션 문자는 본 문자를 합친다.
                steps = _merge(applied, step)
                if steps in tried or steps == applied:
                    continue
                rule = build(case.base_rule, steps)
                if rule is None:
                    continue
                return Proposal(rule, diagnosis, citations, steps)
        return None


def _merge(applied: tuple[Step, ...], step: Step) -> tuple[Step, ...]:
    if step.recipe == "exact":
        return (*applied, step) if step not in applied else applied
    same = [s for s in applied if s.recipe == step.recipe]
    if not same:
        return (*applied, step)
    if step.recipe == "option_char":
        chars = "".join(dict.fromkeys(same[0].param("chars") + step.param("chars")))
        merged = Step("option_char", (("chars", chars),))
        return tuple(merged if s.recipe == "option_char" else s for s in applied)
    if step in applied:
        return applied
    return (*applied, step)
