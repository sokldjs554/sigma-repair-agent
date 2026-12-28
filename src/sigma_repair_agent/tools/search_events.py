"""도구: 조건에 맞는 프로세스 생성 이벤트를 찾아 몇 건인지와 앞의 몇 건을 보여 준다."""

import json
from typing import Annotated, Any, ClassVar, Literal

from pydantic import BaseModel, Field, StringConstraints

from sigma_repair_agent.tools.base import Scope, Strict, json_path, process_events, reading

VALUE_CHARS = 300  # 이벤트의 값을 이보다 길게 돌려주지 않는다
MAX_EVENTS = 10
# 찾은 이벤트에서 보여 주는 필드. 이 가운데 볼 수 있는 것만 나온다.
SHOWN = ("Image", "OriginalFileName", "CommandLine", "ParentImage", "ParentCommandLine")

Name = Annotated[str, StringConstraints(min_length=1, max_length=40)]
Shown = Annotated[str, StringConstraints(max_length=VALUE_CHARS + 10)]


class Condition(Strict):
    field: Name
    op: Literal["contains", "startswith", "endswith", "equals"]
    value: Annotated[str, StringConstraints(min_length=1, max_length=200)]


class Input(Strict):
    logset: Name = Field(description="Name of the log set to search.")
    where: list[Condition] = Field(
        min_length=1,
        max_length=4,
        description="Conditions an event must meet, all of them. Tests ignore case.",
    )
    limit: int = Field(default=5, ge=1, le=MAX_EVENTS, description="How many events to return.")


class Found(Strict):
    record_id: int | None
    fields: dict[Name, Shown]


class Output(Strict):
    logset: Name
    matched: int = Field(ge=0, description="How many events meet the conditions.")
    events: list[Found] = Field(max_length=MAX_EVENTS)


_TESTS = {
    "contains": "instr(lower({x}), lower(?)) > 0",
    "startswith": "substr(lower({x}), 1, length(?)) = lower(?)",
    "endswith": "length({x}) >= length(?) AND substr(lower({x}), -length(?)) = lower(?)",
    "equals": "lower({x}) = lower(?)",
}


class SearchEvents:
    name: ClassVar[str] = "search_events"
    description: ClassVar[str] = (
        "Find process-creation events in a log set that meet all the given conditions. Returns "
        "how many events match and the first few of them. Read-only."
    )
    Input: ClassVar[type[BaseModel]] = Input
    Output: ClassVar[type[BaseModel]] = Output

    def run(self, scope: Scope, args: Any) -> BaseModel:
        assert isinstance(args, Input)
        logset = scope.logset(args.logset)
        where, params = process_events(logset)
        for condition in args.where:
            # 필드 이름은 허용 목록을 지난 것만 SQL에 들어간다. 값은 전부 자리표로 넣는다.
            column = (
                f"CAST(json_extract(e.data, {json_path(scope.field(condition.field))}) AS TEXT)"
            )
            test = _TESTS[condition.op]
            where += f" AND ({test.format(x=column)})"
            params += [condition.value] * test.count("?")
        with reading(logset) as db:
            (matched,) = db.execute(
                f"SELECT count(*) FROM event e WHERE {where}", params
            ).fetchone()
            rows = db.execute(
                f"SELECT e.record_id, e.data FROM event e WHERE {where} ORDER BY e.id LIMIT ?",
                [*params, args.limit],
            ).fetchall()
        events = []
        for record_id, data in rows:
            fields = json.loads(data)
            shown = {
                name: str(fields[name])[:VALUE_CHARS]
                for name in SHOWN
                if name in scope.fields and name in fields
            }
            events.append(Found(record_id=record_id, fields=shown))
        return Output(logset=args.logset, matched=int(matched), events=events)
