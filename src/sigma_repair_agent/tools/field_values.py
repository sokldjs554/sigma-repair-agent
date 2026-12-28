"""도구: 로그 묶음에서 한 필드가 어떤 값을 얼마나 자주 갖는지 센다.

수정안이 조건에 쓰려는 값이 평소에도 흔한 값인지 알아보는 데 쓴다. 예를 들어
`OriginalFileName`이 `msedge.exe`인 프로세스가 정상 로그에 몇 건인지 볼 수 있다.

과제 U5다. 과제 설명은 docs/tasks/U5.md에 있다.
"""

from collections import Counter
from typing import Annotated, Any, ClassVar

from pydantic import BaseModel, Field, StringConstraints

from sigma_repair_agent.tools.base import Scope, Strict, json_path, process_events, reading

# 정한 것
# - limit은 1~10, 기본 10. 값이 흔한지 보는 데는 위의 몇 개면 되고, 전체 규모는 events와 distinct가
#   알려 준다.
# - 값은 150자에서 자르고 "…"를 붙인다. JSON은 `\`와 `"`를 두 글자로 적으므로, 최악에는 값 하나가
#   300자, 10개면 약 3,500자라 대화의 한도 4,000자에 든다.
# - 앞 150자가 같아도 원래 값이 다르면 따로 센다. 그래서 같은 글이 두 번 나올 수 있다.
# - contains는 1~200자(search_events의 값과 같은 한도). 빈 글은 모든 값에 들어 있어 거르는 뜻이
#   없으므로, 필요 없으면 생략하게 한다. 자르기 전의 값 전체에서 찾는다.
# - 대소문자만 다른 값은 합친다. Sigma의 비교가 대소문자를 가리지 않기 때문이다. 가장 많이 나온
#   표기를 돌려준다.
# - 횟수가 같으면 소문자로 바꾼 값의 순서다. 저장된 응답을 재생할 때 결과가 같아야 한다.
# - Output에도 같은 한도를 적어, run이 실수해도 틀이 거르게 한다.
# - 필드는 scope.field를 지난 것만 읽는다. 계정, 장비 이름 같은 값이 보이면 룰이 공격이 아니라
#   녹화한 장비를 외울 수 있다.
MAX_VALUES = 10
VALUE_CHARS = 150
CONTAINS_CHARS = 200

Name = Annotated[str, StringConstraints(min_length=1, max_length=40)]


class Input(Strict):
    logset: Name = Field(description="Name of the log set to count in.")
    field: Name = Field(description="Field whose values are counted.")
    contains: str | None = Field(
        default=None,
        min_length=1,
        max_length=CONTAINS_CHARS,
        description="Count only values containing this text, ignoring case.",
    )
    limit: int = Field(
        default=MAX_VALUES, ge=1, le=MAX_VALUES, description="How many values to return."
    )


class ValueCount(Strict):
    value: Annotated[str, StringConstraints(max_length=VALUE_CHARS + 1)]  # 1은 "…"의 자리
    count: int = Field(ge=1)


class Output(Strict):
    logset: Name
    field: Name
    events: int = Field(ge=0)  # 그 필드가 있는 프로세스 생성 이벤트의 수(`contains`에 맞는 것만)
    distinct: int = Field(ge=0)  # 서로 다른 값의 수
    values: list[ValueCount] = Field(max_length=MAX_VALUES)  # 많이 나온 값부터


class FieldValues:
    name: ClassVar[str] = "field_values"
    description: ClassVar[str] = (
        "Count how often each value of one field occurs among the process-creation events of a "
        "log set, most frequent first. Values that differ only in case are counted together, and "
        'long values are cut and end with "…". Read-only.'
    )
    Input: ClassVar[type[BaseModel]] = Input
    Output: ClassVar[type[BaseModel]] = Output

    def run(self, scope: Scope, args: Any) -> BaseModel:
        """[과제 U5] 검사를 지난 입력을 받아 값을 세고 `Output`을 돌려준다."""
        assert isinstance(args, Input)
        logset = scope.logset(args.logset)
        field = scope.field(args.field)
        where, params = process_events(logset)
        found = "v IS NOT NULL"
        if args.contains is not None:
            # LIKE가 아니라 instr를 써서 %와 _도 글자 그대로 찾는다.
            found += " AND instr(lower(v), lower(?)) > 0"
            params.append(args.contains)
        column = f"CAST(json_extract(e.data, {json_path(field)}) AS TEXT)"
        with reading(logset) as db:
            rows = db.execute(
                f"SELECT lower(v), v, count(*) AS n"
                f" FROM (SELECT {column} AS v FROM event e WHERE {where})"
                f" WHERE {found} GROUP BY v ORDER BY n DESC, v",
                params,
            ).fetchall()

        totals: Counter[str] = Counter()
        spelling: dict[str, str] = {}
        for key, value, count in rows:
            totals[key] += count
            spelling.setdefault(key, value)  # 많이 나온 표기가 먼저 온다
        top = sorted(totals, key=lambda key: (-totals[key], key))[: args.limit]
        values = []
        for key in top:
            value = spelling[key]
            shown = value if len(value) <= VALUE_CHARS else value[:VALUE_CHARS] + "…"
            values.append(ValueCount(value=shown, count=totals[key]))
        return Output(
            logset=args.logset,
            field=field,
            events=sum(totals.values()),
            distinct=len(totals),
            values=values,
        )
