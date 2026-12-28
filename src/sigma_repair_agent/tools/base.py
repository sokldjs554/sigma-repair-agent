"""도구의 틀: 무엇을 볼 수 있는지, 입력과 출력을 어떻게 검사하는지.

도구는 모델이 고른 인자로 불린다. 그래서 인자를 믿지 않는다.
- 입력은 도구마다 정한 모양(pydantic 모델)으로 읽는다. 모르는 항목, 범위를 벗어난 값, 허용하지
  않은 로그 묶음이나 필드는 실행 전에 거절한다.
- 출력도 정한 모양으로 다시 검사한다. 한도를 넘는 결과는 모델에 넘기지 않고 실패로 돌린다.
- 도구가 볼 수 있는 것은 `Scope`에 적힌 것뿐이다. 채점용 로그는 `Scope`에 넣지 않으므로 어떤
  인자를 줘도 닿지 않는다.
- 저장소는 읽기 전용으로 열고, 그 연결에서 읽기 말고는 하지 못하게 막는다. SQL은 도구가 정해
  둔 것만 쓰고, 모델이 준 글은 값으로만 넣는다.
"""

import json
import sqlite3
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from sigma_repair_agent.logs.store import open_readonly
from sigma_repair_agent.sigma.logsource import resolve
from sigma_repair_agent.sigma.runner import RunResult

TIMEOUT_S = 20.0
ERROR_CHARS = 600


class ToolError(Exception):
    """도구를 부를 수 없었거나 도구가 실패했다. `code`는 종류, 글은 모델에 돌려줄 설명이다."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class LogSet:
    """도구가 볼 수 있는 로그 묶음 하나."""

    store: Path
    # 저장소 안에서 볼 수 있는 파일의 해시. None이면 전부 볼 수 있다. 한 저장소에 아직 오지 않은
    # 회차의 로그가 함께 들어 있을 때, 지금까지 온 것만 보이게 하는 데 쓴다.
    files: frozenset[str] | None = None


@dataclass(frozen=True)
class Scope:
    """도구가 닿을 수 있는 것 전부."""

    logsets: Mapping[str, LogSet]
    fields: frozenset[str]  # 읽고 보여 줄 수 있는 필드
    # 조건을 시험해 볼 때 조건을 끼워 넣을 룰(YAML). 조건 말고는 이 룰의 것을 쓴다.
    rule: str = ""
    run: Callable[[str, Path], RunResult] | None = None  # 룰을 저장소에 돌리는 함수

    def logset(self, name: str) -> LogSet:
        if name not in self.logsets:
            known = ", ".join(sorted(self.logsets))
            raise ToolError("not_allowed", f"unknown log set {name!r}. Log sets: {known}")
        return self.logsets[name]

    def field(self, name: str) -> str:
        if name not in self.fields:
            known = ", ".join(sorted(self.fields))
            raise ToolError("not_allowed", f"field {name!r} cannot be read. Fields: {known}")
        return name


class Strict(BaseModel):
    """도구의 입력과 출력이 따르는 기본 설정: 모르는 항목을 받지 않는다."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Tool(Protocol):
    name: ClassVar[str]
    description: ClassVar[str]  # 모델과 MCP 클라이언트에 보여 주는 설명
    Input: ClassVar[type[BaseModel]]
    Output: ClassVar[type[BaseModel]]

    def run(self, scope: Scope, args: Any) -> BaseModel: ...


def spec(tool: Tool) -> dict[str, Any]:
    """모델에 넘기는 도구 설명: 이름, 설명, 인자의 스키마."""
    return {
        "name": tool.name,
        "description": tool.description,
        "parameters": tool.Input.model_json_schema(),
    }


def _problems(error: ValidationError) -> str:
    parts = []
    for issue in error.errors(include_url=False, include_input=False)[:6]:
        where = ".".join(str(p) for p in issue["loc"]) or "(input)"
        parts.append(f"{where}: {issue['msg']}")
    return "; ".join(parts)[:ERROR_CHARS]


def call(tool: Tool, scope: Scope, arguments: Mapping[str, Any] | str) -> dict[str, Any]:
    """인자를 검사하고, 도구를 부르고, 결과를 검사해 돌려준다. 실패하면 `ToolError`다."""
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments or "{}")
        except ValueError as error:
            raise ToolError("invalid_input", "the arguments are not valid JSON") from error
    if not isinstance(arguments, Mapping):
        raise ToolError("invalid_input", "the arguments must be a JSON object")
    try:
        args = tool.Input.model_validate(dict(arguments), strict=True)
    except ValidationError as error:
        raise ToolError("invalid_input", _problems(error)) from error
    try:
        result = tool.run(scope, args)
    except ToolError:
        raise
    except NotImplementedError as error:
        raise ToolError(
            "not_implemented", f"the tool {tool.name} is not implemented yet"
        ) from error
    except (sqlite3.Error, OSError, ValueError) as error:
        raise ToolError("failed", f"the tool failed ({type(error).__name__})") from error
    try:
        checked = tool.Output.model_validate(result.model_dump(), strict=True)
    except ValidationError as error:
        # 도구가 약속한 모양이나 한도를 어겼다. 결과를 넘기지 않는다.
        raise ToolError(
            "invalid_output", f"the tool returned a result outside its limits: {_problems(error)}"
        ) from error
    return checked.model_dump(mode="json")


_READS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}


def _read_only(action: int, arg1: Any, arg2: Any, db_name: Any, source: Any) -> int:
    blocked = action == sqlite3.SQLITE_FUNCTION and str(arg2).lower() == "load_extension"
    return sqlite3.SQLITE_OK if action in _READS and not blocked else sqlite3.SQLITE_DENY


@contextmanager
def reading(logset: LogSet, timeout_s: float = TIMEOUT_S) -> Iterator[sqlite3.Connection]:
    """로그 묶음을 읽기 전용으로 연다. 이 연결로는 읽기만 되고, 정해 둔 시간이 지나면 끊긴다."""
    db = open_readonly(logset.store)
    deadline = time.monotonic() + timeout_s
    db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 20000)
    db.set_authorizer(_read_only)
    try:
        yield db
    except sqlite3.OperationalError as error:
        if "interrupt" in str(error).lower():
            raise ToolError("failed", "the lookup took too long and was stopped") from error
        raise
    finally:
        db.close()


def process_events(logset: LogSet) -> tuple[str, list[Any]]:
    """프로세스 생성 이벤트만 고르는 SQL 조건과 그 값. 볼 수 있는 파일의 제한도 여기에 들어간다.

    Sysmon의 프로세스 생성 이벤트만 본다. 이 프로젝트의 룰과 공격 로그가 쓰는 이벤트다.
    """
    scopes = [s for s in resolve("windows", "process_creation", None).scopes if not s.field_mapping]
    clauses, params = [], []
    for s in scopes:
        channels, ids = s.channels or (), s.event_ids or ()
        clauses.append(
            f"(e.channel IN ({','.join('?' * len(channels))})"
            f" AND e.event_id IN ({','.join('?' * len(ids))}))"
        )
        params += [*channels, *ids]
    where = f"({' OR '.join(clauses)})"
    if logset.files is not None:
        marks = ",".join("?" * len(logset.files))
        where += f" AND e.file_id IN (SELECT id FROM source_file WHERE sha256 IN ({marks}))"
        params += sorted(logset.files)
    return where, params


def json_path(field: str) -> str:
    """필드 이름을 JSON 경로로 바꾼다. 이름은 `Scope.field`를 지난 것만 준다."""
    return "'$." + json.dumps(field).replace("'", "''") + "'"
