"""정규식에서 없어도 되는 부분을 모두 있어야 하는 것으로 바꾼다.

`/d"?e"?lete`는 따옴표가 없어도 맞아서 예전 공격에도 맞는다. 그래서 값을 그대로 돌려 보면 외운
값으로 보이지 않는다. 따옴표를 모두 있어야 하는 것으로 바꾸면 `/d"e"lete`가 되고, 놓친
이벤트에만 맞는다. 방금 본 자리에만 허용했다는 뜻이다. `/"?d"?e"?l"?e"?t"?e`처럼 보지 않은
자리까지 허용한 것은 바꾸면 놓친 이벤트에도 맞지 않는다.
"""

import re

_QUANTIFIER = re.compile(r"([?*+]|\{\d+(?:,\d*)?\})(\??)")
_GROUP_START = re.compile(r"\((\?(?:P?<\w+>|[a-zA-Z-]*:))?")


def _atom_end(pattern: str, start: int) -> int:
    """`start`에서 시작하는 글자, 글자 묶음, 괄호 묶음 하나가 끝나는 자리."""
    char = pattern[start]
    if char == "\\":
        return min(start + 2, len(pattern))
    if char == "[":
        i = start + 1
        i += pattern.startswith("^", i)
        i += pattern.startswith("]", i)  # 맨 앞의 `]`는 글자다
        while i < len(pattern) and pattern[i] != "]":
            i += 2 if pattern[i] == "\\" else 1
        return min(i + 1, len(pattern))
    if char == "(":
        i = start + 1
        while i < len(pattern) and pattern[i] != ")":
            i = _atom_end(pattern, i)
        return min(i + 1, len(pattern))
    return start + 1


def with_every_option(pattern: str) -> str:
    """없어도 되는 부분(`?`, `*`, `{0,n}`)을 한 번은 나와야 하는 것으로 바꾼 정규식.

    아무 글자나 뜻하는 `.`에 붙은 것은 그대로 둔다. 특정한 글자를 허용한 것이 아니기 때문이다.
    """
    out, i = [], 0
    while i < len(pattern):
        end = _atom_end(pattern, i)
        atom = pattern[i:end]
        if atom.startswith("(") and atom.endswith(")") and not re.match(r"\(\?[a-zA-Z-]+\)", atom):
            head = _GROUP_START.match(atom)
            assert head is not None
            atom = head[0] + with_every_option(atom[head.end() : -1]) + ")"
        i = end
        found = _QUANTIFIER.match(pattern, i)
        if found:
            i = found.end()
            count, lazy = found.groups()
            if atom != ".":
                if count == "?":
                    count = lazy = ""
                elif count == "*":
                    count = "+"
                elif count.startswith("{0,"):
                    count = "{1," + count[3:]
            atom += count + lazy
        out.append(atom)
    return "".join(out)
