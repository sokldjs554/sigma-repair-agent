"""Windows 명령줄을 토큰으로 나눈다.

바꾸지 않은 부분이 원본과 한 글자도 달라지지 않도록, 토큰마다 원래 위치를 들고 다니고
고칠 때는 그 자리만 갈아 끼운다.
"""

import re
from dataclasses import dataclass

# 명령 안에서 다른 프로그램을 띄우는 실행 파일. 이 이름이 인자로 나오면 그 뒤는 다른
# 프로그램의 명령줄이므로 건드리지 않는다.
LAUNCHERS = frozenset(
    {"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32"}
)
# cmd가 직접 해석하는 문자. 이 문자가 있으면 안쪽 명령의 경계를 확신할 수 없다.
_CMD_META = frozenset("&|<>^%()\r\n")
_OPTION = re.compile(r"([-/])([A-Za-z?][A-Za-z0-9_-]*)((?:[:=].*)?)", re.DOTALL)
_EXE_SUFFIXES = (".exe", ".com")


@dataclass(frozen=True)
class Token:
    start: int
    end: int
    text: str

    @property
    def quoted(self) -> bool:
        return len(self.text) >= 2 and self.text[0] == '"' and self.text[-1] == '"'

    @property
    def bare(self) -> str:
        return self.text[1:-1] if self.quoted else self.text


@dataclass(frozen=True)
class Option:
    char: str
    name: str
    rest: str  # ":값"이나 "=값"처럼 붙어 있는 부분


@dataclass(frozen=True)
class Command:
    exe: str  # 확장자를 뗀 소문자 이름
    tokens: tuple[Token, ...]  # tokens[0]이 실행 파일


def tokenize(text: str, base: int = 0) -> list[Token]:
    """공백으로 나누되 큰따옴표 안의 공백은 나누지 않는다. `\\"`는 따옴표를 닫지 않는다."""
    tokens: list[Token] = []
    start: int | None = None
    in_quotes = False
    for i, ch in enumerate(text):
        if ch == '"' and not (i > 0 and text[i - 1] == "\\"):
            in_quotes = not in_quotes
        if ch.isspace() and not in_quotes:
            if start is not None:
                tokens.append(Token(base + start, base + i, text[start:i]))
                start = None
        elif start is None:
            start = i
    if start is not None:
        tokens.append(Token(base + start, base + len(text), text[start:]))
    return tokens


def splice(text: str, replacements: list[tuple[Token, str]]) -> str:
    """토큰 자리만 새 글자로 바꾼다."""
    out = text
    for token, new in sorted(replacements, key=lambda pair: pair[0].start, reverse=True):
        out = out[: token.start] + new + out[token.end :]
    return out


def stem(path: str) -> str:
    """경로나 이름에서 실행 파일의 이름만 소문자로 뽑는다(`C:\\x\\Reg.EXE` → `reg`)."""
    name = re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()
    for suffix in _EXE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def parse_option(token: Token) -> Option | None:
    """`/f`, `-enc`, `/node:host` 같은 옵션이면 나눠서 돌려준다. 따옴표로 싼 것은 값으로 본다."""
    if token.quoted:
        return None
    match = _OPTION.fullmatch(token.text)
    if match is None:
        return None
    return Option(match.group(1), match.group(2), match.group(3))


def split_commands(image: str, command_line: str) -> list[Command]:
    """명령줄에서 우리가 문법을 아는 명령을 찾는다.

    첫 번째는 프로세스 자신의 명령이다. `cmd /c <명령>`이고 안쪽이 단순하면 안쪽 명령이
    두 번째로 온다. 안쪽에 cmd가 해석하는 문자가 있으면 안쪽은 돌려주지 않는다.
    """
    tokens = tokenize(command_line)
    if not tokens:
        return []
    own = stem(image)
    if own == "cmd":
        for i, token in enumerate(tokens[1:], start=1):
            if token.bare.lower() in ("/c", "/k"):
                commands = [Command(own, tuple(tokens[: i + 1]))]
                inner = _inner_command(command_line, token.end)
                if inner is not None:
                    commands.append(inner)
                return commands
        return [Command(own, tuple(tokens))]
    for i, token in enumerate(tokens[1:], start=1):
        if " " not in token.bare and parse_option(token) is None and stem(token.bare) in LAUNCHERS:
            return [Command(own, tuple(tokens[:i]))]
    return [Command(own, tuple(tokens))]


def _inner_command(command_line: str, start: int) -> Command | None:
    rest = command_line[start:]
    lead = len(rest) - len(rest.lstrip())
    body = rest.strip()
    offset = start + lead
    if len(body) >= 2 and body[0] == '"' and body[-1] == '"' and '"' not in body[1:-1]:
        body, offset = body[1:-1], offset + 1
    if not body.strip() or _CMD_META & set(body):
        return None
    tokens = tokenize(body, offset)
    return Command(stem(tokens[0].bare), tuple(tokens))
