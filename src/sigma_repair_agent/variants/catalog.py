"""실행 파일마다 "이렇게 바꿔 써도 똑같이 동작한다"가 확인된 변형의 목록.

ArgFuscator(https://github.com/wietze/ArgFuscator.net)의 모델 파일을 읽는다. 모델은 실행
파일 하나를 특정 버전에서 시험한 결과다. 목록에 없는 실행 파일이나 목록이 허용하지 않은
변형은 만들지 않는다. 모델 파일은 GPL-3.0이라 저장소에 넣지 않고 받아서 쓴다
(`data/sources.yml`의 `argfuscator`).
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_VALUE_CHARS = ":="
_OPTION_CHARS = "-/"


@dataclass(frozen=True)
class Parameter:
    names: tuple[str, ...]  # 옵션 문자를 뗀 소문자 이름. 같은 옵션의 다른 이름이 함께 온다.
    value_count: int

    @property
    def canonical(self) -> str:
        return max(self.names, key=len)


@dataclass(frozen=True)
class Model:
    exe: str
    version: str  # 시험한 실행 파일 버전
    os_version: str
    option_chars: tuple[str, ...] = ()  # 서로 바꿔 쓸 수 있는 옵션 문자
    path_dot: bool = False  # 경로에 `.\\`을 끼워도 된다
    path_extra: bool = False  # 구분자를 겹쳐 써도 된다
    path_swap: bool = False  # `\\`와 `/`를 바꿔 써도 된다
    shorthands: bool = False  # 옵션 이름을 앞부분만 써도 된다
    # 따옴표 쌍을 끼워도 되는 인자의 종류("argument", "value", "path", "url")
    quote_types: frozenset[str] = frozenset()
    parameters: tuple[Parameter, ...] = ()

    @property
    def evidence(self) -> str:
        return f"ArgFuscator 모델 {self.exe} (실행 파일 {self.version}, Windows {self.os_version})"

    def resolve(self, name: str) -> Parameter | None:
        """옵션 이름이나 그 줄임말이 가리키는 옵션. 여럿에 걸리면 None이다."""
        name = name.lower()
        for parameter in self.parameters:
            if name in parameter.names:
                return parameter
        hits = [
            p for p in self.parameters if any(n.startswith(name) for n in p.names) and len(name) > 0
        ]
        return hits[0] if len(hits) == 1 else None

    def spellings(self, name: str) -> tuple[str, ...]:
        """`name`과 바꿔 쓸 수 있는 이름들(자신 포함). 줄여 쓸 수 없으면 빈 튜플이다.

        목록의 다른 이름과 헷갈리지 않는 가장 짧은 앞부분부터 전체 이름까지다.
        """
        if not self.shorthands:
            return ()
        every = {n for p in self.parameters for n in p.names}
        name = name.lower()
        for full in sorted(every, key=len, reverse=True):
            if len(full) <= 1 or not full.startswith(name):
                continue
            others = every - {full}
            for length in range(1, len(full)):
                if all(other[:length] != full[:length] for other in others):
                    options = tuple(full[:k] for k in range(length, len(full) + 1))
                    return options if name in options else ()
        return ()


def _parse(exe: str, profile: dict[str, Any]) -> Model:
    parameters = profile.get("parameters") or {}
    modifiers = parameters.get("modifiers") or {}
    chars: tuple[str, ...] = ()
    substitution = modifiers.get("OptionCharSubstitution")
    if substitution and "argument" in substitution.get("AppliesTo", []):
        chars = tuple(substitution.get("OutputOptionChars") or ())
    paths = modifiers.get("FilePathTransformer") or {}
    on_paths = "path" in paths.get("AppliesTo", [])
    listed = []
    for entry in parameters.get("arguments") or []:
        names = tuple(
            dict.fromkeys(
                n.lower().lstrip(_OPTION_CHARS).rstrip(_VALUE_CHARS) for n in entry["Arguments"]
            )
        )
        listed.append(Parameter(names, int(entry.get("ValueCount", 0))))
    return Model(
        exe=exe,
        version=str(profile.get("executableVersion") or "?"),
        os_version=str(profile.get("operatingSystemVersion") or "?"),
        option_chars=chars,
        path_dot=on_paths and bool(paths.get("PathTraversal")),
        path_extra=on_paths and bool(paths.get("ExtraSlashes")),
        path_swap=on_paths and bool(paths.get("SubstituteSlashes")),
        shorthands="Shorthands" in modifiers and bool(listed),
        quote_types=frozenset((modifiers.get("QuoteInsertion") or {}).get("AppliesTo") or ()),
        parameters=tuple(listed),
    )


class Catalog:
    def __init__(self, models: dict[str, Model]):
        self._models = models

    @classmethod
    def load(cls, models_dir: Path) -> "Catalog":
        """`models/*.json`에서 Windows 항목만 읽는다. 항목이 여럿이면 파일에 먼저 나온 것을 쓴다."""
        models: dict[str, Model] = {}
        for path in sorted(models_dir.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            for profile in data.get("profiles") or []:
                if profile.get("platform") == "windows":
                    models[path.stem.lower()] = _parse(path.stem.lower(), profile)
                    break
        if not models:
            raise FileNotFoundError(f"no Windows models under {models_dir}")
        return cls(models)

    def get(self, exe: str) -> Model | None:
        return self._models.get(exe.lower())

    def __len__(self) -> int:
        return len(self._models)
