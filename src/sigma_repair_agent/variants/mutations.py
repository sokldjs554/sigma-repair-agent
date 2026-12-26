"""변형 규칙. 규칙 하나는 프로세스 생성 이벤트 하나의 필드를 받아 가능한 변형을 모두 낸다.

모든 규칙은 "이렇게 바꿔도 같은 공격이 실행된다"는 근거가 있을 때만 변형을 낸다. 근거가
없으면 아무것도 내지 않는다. 근거의 출처는 `docs/variants.md`에 규칙별로 적었다.
"""

import itertools
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from sigma_repair_agent.variants.catalog import Catalog, Model
from sigma_repair_agent.variants.cmdline import (
    Command,
    Token,
    parse_option,
    splice,
    split_commands,
    stem,
    tokenize,
)

Fields = Mapping[str, str]

# 바꿔 넣을 이름과 위치. 수정에 보여 주는 값과 채점에 쓰는 값을 나눠, 룰이 보여 준 값
# 하나만 외워서는 채점을 통과하지 못하게 한다. 실제 Windows 구성 요소의 이름은 쓰지 않는다.
RENAME_POOL: dict[str, tuple[str, ...]] = {
    "repair": ("hostsvc", "mstools", "winhelper"),
    "scoring": ("sysmgr", "datasync", "apphost32"),
}
RELOCATE_POOL: dict[str, tuple[str, ...]] = {
    "repair": ("C:\\Users\\Public\\", "C:\\ProgramData\\"),
    "scoring": ("C:\\Windows\\Temp\\", "C:\\Users\\Public\\Documents\\", "C:\\Temp\\"),
}
# 뒤에 오는 것이 스크립트 본문이라 그 뒤를 건드리면 안 되는 옵션.
TERMINAL = {"powershell": frozenset({"command", "c", "file", "encodedcommand"})}
_ABSOLUTE_PATH = re.compile(r'(?:[A-Za-z]:\\|\\\\)[^"*?<>|]*')
_SEPARATOR = re.compile(r"(?<=[^\\/])[\\/](?=[^\\/])")
_REGISTRY_KEY = re.compile(r"(?:\\\\[^\\]+\\)?HK(?:LM|CU|CR|U|CC|EY_)", re.IGNORECASE)
_FILE_NAME = re.compile(r"[^/:=]+\.[A-Za-z0-9]{1,5}")
_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
ORDER_EVIDENCE_FILE = Path(__file__).with_name("option_order.yml")
MAX_ORDER_UNITS = 6


@dataclass(frozen=True)
class Candidate:
    kind: str
    param: str  # 무엇을 어떻게 바꿨는지. 같은 입력이면 항상 같은 글자다.
    changes: tuple[tuple[str, str], ...]  # (필드, 새 값)
    pool: str = ""  # 값을 나눠 쓰는 규칙이면 "repair"나 "scoring"
    evidence: str = ""


@dataclass(frozen=True)
class Context:
    catalog: Catalog
    order_pairs: Mapping[tuple[str, str], frozenset[frozenset[str]]]


@cache
def load_order_evidence(path: Path = ORDER_EVIDENCE_FILE) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data


def order_pairs(evidence: Mapping[str, Any]) -> dict[tuple[str, str], frozenset[frozenset[str]]]:
    """(실행 파일, 동사)마다 두 순서가 모두 확인된 옵션 쌍."""
    return {
        (entry["exe"], entry["verb"]): frozenset(frozenset(p["options"]) for p in entry["pairs"])
        for entry in evidence["entries"]
    }


def _split_path(path: str) -> tuple[str, str]:
    cut = max(path.rfind("\\"), path.rfind("/")) + 1
    return path[:cut], path[cut:]


def _extension(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""


def _retarget_command_line(command_line: str, image: str, new_image: str, full: bool) -> str:
    """명령줄 맨 앞의 실행 파일 표기를 새 경로에 맞춘다.

    맨 앞 토큰이 이 프로세스의 실행 파일을 가리키지 않으면 명령줄은 그대로 둔다.
    `full`이면 전체 경로로 쓴다(PATH에 없는 곳으로 옮겼으므로 이름만으로는 실행되지 않는다).
    """
    tokens = tokenize(command_line)
    if not tokens or stem(tokens[0].bare) != stem(image):
        return command_line
    first = tokens[0]
    if full:
        bare = new_image
    else:
        folder, old_name = _split_path(first.bare)
        new_name = _split_path(new_image)[1]
        bare = folder + (
            new_name if _extension(old_name) else new_name[: -len(_extension(new_name))]
        )
    text = f'"{bare}"' if first.quoted or " " in bare else bare
    return splice(command_line, [(first, text)])


def rename(fields: Fields, ctx: Context) -> list[Candidate]:
    """실행 파일을 같은 폴더에서 다른 이름으로 바꾼다. 파일 내용은 같으므로 해시와
    OriginalFileName은 그대로다."""
    image = fields.get("Image", "")
    folder, name = _split_path(image)
    if not folder or not name:
        return []
    out = []
    for pool, names in RENAME_POOL.items():
        for new in names:
            new_image = folder + new + _extension(name)
            changes = [("Image", new_image)]
            if "CommandLine" in fields:
                new_cl = _retarget_command_line(fields["CommandLine"], image, new_image, False)
                if new_cl != fields["CommandLine"]:
                    changes.append(("CommandLine", new_cl))
            out.append(Candidate("rename", f"name={new}", tuple(changes), pool, EVIDENCE["rename"]))
    return out


def relocate(fields: Fields, ctx: Context) -> list[Candidate]:
    """실행 파일을 같은 이름으로 다른 폴더에 복사해 거기서 실행한다."""
    image = fields.get("Image", "")
    folder, name = _split_path(image)
    if not folder or not name:
        return []
    out = []
    for pool, folders in RELOCATE_POOL.items():
        for new_folder in folders:
            if new_folder.lower() == folder.lower():
                continue
            new_image = new_folder + name
            changes = [("Image", new_image)]
            if "CommandLine" in fields:
                new_cl = _retarget_command_line(fields["CommandLine"], image, new_image, True)
                if new_cl != fields["CommandLine"]:
                    changes.append(("CommandLine", new_cl))
            out.append(
                Candidate(
                    "relocate", f"folder={new_folder}", tuple(changes), pool, EVIDENCE["relocate"]
                )
            )
    return out


def _option_region(command: Command, model: Model | None) -> list[Token]:
    """이 명령 자신의 옵션과 값이 놓인 토큰들. 확신할 수 없는 지점에서 멈춘다."""
    tokens = list(command.tokens[1:])
    if model is None or not model.parameters:
        return tokens
    region: list[Token] = []
    i = 0
    while i < len(tokens):
        option = parse_option(tokens[i])
        parameter = model.resolve(option.name) if option else None
        if parameter is None:
            break  # 모르는 옵션이거나 스크립트 본문의 시작
        region.append(tokens[i])
        if parameter.names and set(parameter.names) & TERMINAL.get(command.exe, frozenset()):
            break
        values = tokens[i + 1 : i + 1 + parameter.value_count]
        region.extend(values)
        i += 1 + len(values)
    return region


def _supported(fields: Fields, ctx: Context) -> list[tuple[Command, Model | None, list[Token]]]:
    image, command_line = fields.get("Image", ""), fields.get("CommandLine", "")
    if not image or not command_line:
        return []
    out = []
    for command in split_commands(image, command_line):
        command = _own_part(command, ctx)
        model = ctx.catalog.get(command.exe)
        out.append((command, model, _option_region(command, model)))
    return out


def _own_part(command: Command, ctx: Context) -> Command:
    """인자 자리에 문법이 따로 있는 다른 프로그램이 나오면 그 앞까지만 이 명령으로 본다.

    `psexec -s reg save ...`에서 `reg` 뒤는 reg의 명령줄이다. psexec에 대한 근거로 그 부분을
    바꿀 수는 없다. 프로그램 이름이 아니라 그냥 값이었다면 변형을 덜 만들 뿐이다.
    """
    for i, token in enumerate(command.tokens[1:], start=1):
        if " " in token.bare or parse_option(token) is not None:
            continue
        if ctx.catalog.get(stem(token.bare)) is not None:
            return Command(command.exe, command.tokens[:i])
    return command


def option_char(fields: Fields, ctx: Context) -> list[Candidate]:
    """옵션 앞의 문자를 그 실행 파일이 똑같이 받아들이는 다른 문자로 바꾼다(`/f` ↔ `-f`)."""
    out = []
    for _command, model, region in _supported(fields, ctx):
        if model is None or len(model.option_chars) < 2:
            continue
        options = [
            (t, o) for t in region if (o := parse_option(t)) and o.char in model.option_chars
        ]
        for char in model.option_chars:
            movable = [(t, o) for t, o in options if o.char != char]
            picks = [("all", movable)] if len(movable) > 1 else []
            picks += [(str(t.start), [(t, o)]) for t, o in movable]
            for label, chosen in picks:
                new = splice(fields["CommandLine"], [(t, char + t.text[1:]) for t, _ in chosen])
                out.append(
                    Candidate(
                        "option_char",
                        f"char=U+{ord(char):04X};at={label}",
                        (("CommandLine", new),),
                        evidence=model.evidence,
                    )
                )
    return out


def option_short(fields: Fields, ctx: Context) -> list[Candidate]:
    """옵션 이름을 다른 옵션과 헷갈리지 않는 길이로 줄이거나 늘려 쓴다(`-NoProfile` ↔ `-NoP`)."""
    out = []
    for _command, model, region in _supported(fields, ctx):
        if model is None or not model.shorthands:
            continue
        for token in region:
            option = parse_option(token)
            if option is None:
                continue
            for spelling in model.spellings(option.name):
                if spelling == option.name.lower():
                    continue
                kept = option.name[: len(spelling)]  # 원래 쓴 대소문자를 살린다
                new_name = kept + spelling[len(kept) :]
                new = splice(fields["CommandLine"], [(token, option.char + new_name + option.rest)])
                out.append(
                    Candidate(
                        "option_short",
                        f"at={token.start};as={spelling}",
                        (("CommandLine", new),),
                        evidence=model.evidence,
                    )
                )
    return out


def arg_path(fields: Fields, ctx: Context) -> list[Candidate]:
    """인자로 준 파일 경로를 Windows가 같은 경로로 읽는 다른 표기로 바꾼다."""
    out = []
    for command, model, region in _supported(fields, ctx):
        if model is None or not (model.path_dot or model.path_extra or model.path_swap):
            continue
        # 옵션 목록이 있는 실행 파일(PowerShell)은 스크립트 본문이 뒤따르므로, 자신의 옵션과
        # 값이 놓인 범위 안의 경로만 바꾼다. 본문 안의 경로는 이 근거로 보증되지 않는다.
        for token in region if model.parameters else command.tokens[1:]:
            bare = token.bare
            if _ABSOLUTE_PATH.fullmatch(bare) is None:
                continue
            for match in _SEPARATOR.finditer(bare):
                at, sep = match.start(), match.group()
                forms = []
                if model.path_extra:
                    forms.append(("extra", sep + sep))
                if model.path_dot:
                    forms.append(("dot", f"{sep}.{sep}"))
                if model.path_swap and bare[at - 1] != ":":
                    forms.append(("swap", "/" if sep == "\\" else "\\"))
                for form, text in forms:
                    changed = bare[:at] + text + bare[at + 1 :]
                    quoted = f'"{changed}"' if token.quoted else changed
                    new = splice(fields["CommandLine"], [(token, quoted)])
                    out.append(
                        Candidate(
                            "arg_path",
                            f"form={form};at={token.start + at}",
                            (("CommandLine", new),),
                            evidence=model.evidence,
                        )
                    )
    return out


def _quote_type(token: Token) -> str:
    """목록이 인자를 나누는 네 종류 가운데 이 토큰이 어디에 드는가."""
    if "://" in token.text:
        return "url"
    # `--output`처럼 줄표가 둘인 옵션도 옵션이다.
    if parse_option(token) is not None or token.text.startswith("-"):
        return "argument"
    # 폴더 없이 쓴 파일 이름도 경로로 본다. 목록이 경로를 뺀 실행 파일에서 건드리지 않기 위해서다.
    if "\\" in token.text or _FILE_NAME.fullmatch(token.text):
        return "path"
    return "value"


def _quote_slots(text: str) -> list[int]:
    """따옴표 쌍을 끼울 수 있는 자리. 한 쌍은 `:`나 `=`로 나뉜 조각 하나 안에 둔다.

    목록을 만든 도구는 글자와 숫자, `-`, `/` 뒤에 같은 부류의 글자가 이어질 때 따옴표를
    끼운다. 여기서는 그보다 좁게, 양쪽이 모두 글자나 숫자인 자리만 쓴다. `\\` 바로 뒤의
    따옴표는 다른 뜻이 되므로 생기지 않게 한다.
    """
    start = 0
    for end in [i for i, c in enumerate(text) if c in ":="] + [len(text)]:
        slots = [
            i + 1 for i in range(start, end - 1) if text[i] in _ALNUM and text[i + 1] in _ALNUM
        ]
        if len(slots) >= 2:
            return slots
        start = end + 1
    return []


def _with_quotes(text: str, first: int, second: int) -> str:
    return text[:first] + '"' + text[first:second] + '"' + text[second:]


def quote_insert(fields: Fields, ctx: Context) -> list[Candidate]:
    """인자 안에 따옴표 한 쌍을 끼운다(`/transfer` → `/tr"ansf"er`).

    Windows 프로그램은 대부분 명령줄을 인자로 나눌 때 이런 따옴표를 떼어 내므로 같은
    인자를 받는다. 실행 파일마다 다르므로, 목록이 그 실행 파일의 그 종류 인자에 대해
    확인한 경우에만 만든다. 한 변형은 바꿀 수 있는 인자 전부에 같은 방식으로 적용한다.
    룰이 어느 인자를 보든 변형이 그 인자에 닿게 하기 위해서다.
    """
    own = stem(fields.get("Image", ""))
    out = []
    for command, model, region in _supported(fields, ctx):
        # cmd를 거치는 안쪽 명령은 건드리지 않는다. cmd는 따옴표의 수에 따라 맨 앞과 맨 뒤의
        # 따옴표를 떼기도 해서, 따옴표를 더하면 다른 명령이 될 수 있다.
        if model is None or not model.quote_types or command.exe != own:
            continue
        slots = {}
        for token in region if model.parameters else command.tokens[1:]:
            # 와일드카드가 든 인자는 따옴표 안에서 펼쳐지지 않는 프로그램이 있어 건드리지 않는다.
            if set('"*?') & set(token.text) or _REGISTRY_KEY.match(token.text):
                continue
            if _quote_type(token) in model.quote_types and (found := _quote_slots(token.text)):
                slots[token] = found
        if not slots:
            continue
        forms = {"wide": (0, -1), "head": (0, 1), "tail": (-2, -1)}
        for form, (first, second) in forms.items():
            new = splice(
                fields["CommandLine"],
                [(t, _with_quotes(t.text, s[first], s[second])) for t, s in slots.items()],
            )
            out.append(
                Candidate(
                    "quote_insert",
                    f"form={form}",
                    (("CommandLine", new),),
                    evidence=model.evidence + ", QuoteInsertion",
                )
            )
    return out


@dataclass(frozen=True)
class OrderUnits:
    verb: str
    units: tuple[tuple[Token, ...], ...]  # 옵션 하나와 그 값들
    names: tuple[str, ...]  # 단위마다 옵션 이름


def order_units(command: Command, model: Model | None) -> OrderUnits | None:
    """자리를 바꿀 수 있는 단위(옵션과 그 값)로 묶는다. 묶음을 확신할 수 없으면 None이다."""
    region = _option_region(command, model)
    if model is not None and model.parameters:
        verb = ""
        if region and (last := parse_option(region[-1])) is not None:
            resolved = model.resolve(last.name)
            if resolved and set(resolved.names) & TERMINAL.get(command.exe, frozenset()):
                region = region[:-1]  # 스크립트를 여는 옵션은 맨 뒤에 그대로 둔다
    else:
        if not region:
            return None
        first = parse_option(region[0])
        verb = first.name.lower() if first else region[0].bare.lower()
        region = region[1:]
        while region and parse_option(region[0]) is None:
            region = region[1:]  # 동사 뒤의 위치 인자(reg의 키 이름 등)는 제자리에 둔다
    units: list[list[Token]] = []
    names: list[str] = []
    for token in region:
        option = parse_option(token)
        if option is not None:
            name = option.name.lower()
            if model is not None and (resolved := model.resolve(name)) is not None:
                name = resolved.canonical
            units.append([token])
            names.append(name)
        elif units:
            units[-1].append(token)
        else:
            return None
    if len(set(names)) != len(names):
        return None  # 같은 옵션이 두 번 나오면 어느 쪽이 유효한지 순서에 달려 있을 수 있다
    return OrderUnits(verb, tuple(tuple(u) for u in units), tuple(names))


def option_order(fields: Fields, ctx: Context) -> list[Candidate]:
    """옵션의 순서를 바꾼다. 자리가 바뀌는 쌍마다 두 순서가 모두 확인돼 있어야 한다."""
    out = []
    for command, model, _region in _supported(fields, ctx):
        grouped = order_units(command, model)
        if grouped is None or not 2 <= len(grouped.units) <= MAX_ORDER_UNITS:
            continue
        allowed = ctx.order_pairs.get((command.exe, grouped.verb))
        if not allowed:
            continue
        count = len(grouped.units)
        text = fields["CommandLine"]
        spans = [(u[0].start, u[-1].end) for u in grouped.units]
        gaps = [text[spans[i][1] : spans[i + 1][0]] for i in range(count - 1)]
        for order in itertools.permutations(range(count)):
            if order == tuple(range(count)):
                continue
            # 뒤에 있던 것이 앞으로 온 쌍이 모두 근거에 있어야 한다
            moved = [
                frozenset((grouped.names[order[a]], grouped.names[order[b]]))
                for a in range(count)
                for b in range(a + 1, count)
                if order[a] > order[b]
            ]
            if not all(pair in allowed for pair in moved):
                continue
            pieces = [text[spans[i][0] : spans[i][1]] for i in order]
            body = pieces[0] + "".join(
                gap + piece for gap, piece in zip(gaps, pieces[1:], strict=True)
            )
            new = text[: spans[0][0]] + body + text[spans[-1][1] :]
            out.append(
                Candidate(
                    "option_order",
                    "order=" + ",".join(str(i) for i in order),
                    (("CommandLine", new),),
                    evidence=f"{command.exe} {grouped.verb}".strip() + "의 옵션 순서 근거",
                )
            )
    return out


EVIDENCE = {
    "rename": "MITRE ATT&CK T1036.003 (Rename Legitimate Utilities)",
    "relocate": "MITRE ATT&CK T1036.003; Atomic Red Team T1036.003의 복사 실행 시험",
}

# 종류의 이름 → (규칙, 사용자와 합의한 갈래 중 어디에 속하는가)
KINDS: dict[str, tuple[Callable[[Fields, Context], list[Candidate]], str]] = {
    "rename": (rename, "파일 이름 변경"),
    "relocate": (relocate, "경로 변경"),
    "arg_path": (arg_path, "경로 변경"),
    "option_char": (option_char, "옵션의 다른 표기"),
    "option_short": (option_short, "옵션의 다른 표기"),
    "option_order": (option_order, "옵션 순서"),
    # 네 갈래를 정한 뒤, 사람이 쓴 룰의 결과와 공개된 다른 측정을 보고 사용자와 함께 더했다.
    "quote_insert": (quote_insert, "따옴표 끼워 넣기"),
}


def candidates(kind: str, fields: Fields, ctx: Context) -> list[Candidate]:
    """한 종류의 변형을 모두 낸다. 결과가 같은 것은 하나만 남기고, 원본과 같은 것은 뺀다."""
    seen: set[tuple[tuple[str, str], ...]] = set()
    out = []
    for candidate in KINDS[kind][0](fields, ctx):
        if candidate.changes in seen:
            continue
        if all(fields.get(name) == value for name, value in candidate.changes):
            continue
        seen.add(candidate.changes)
        out.append(candidate)
    return out
