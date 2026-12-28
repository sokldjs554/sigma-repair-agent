"""도구: 로그 묶음에서 한 필드가 어떤 값을 얼마나 자주 갖는지 센다.

수정안이 조건에 쓰려는 값이 평소에도 흔한 값인지 알아보는 데 쓴다. 예를 들어
`OriginalFileName`이 `msedge.exe`인 프로세스가 정상 로그에 몇 건인지 볼 수 있다.

사용자 과제 U5다. 과제 설명은 docs/tasks/U5.md에 있다. 아래 `Input`과 `Output`에는 항목의
이름과 자료형만 적어 두었다. 값의 범위와 한도를 정하고 `run`을 채우는 것이 과제다.
"""

from typing import Any, ClassVar

from pydantic import BaseModel

from sigma_repair_agent.tools.base import Scope, Strict


class Input(Strict):
    logset: str  # 값을 셀 로그 묶음의 이름
    field: str  # 값을 셀 필드
    contains: str | None = None  # 주면, 이 글이 들어 있는 값만 센다(대소문자를 가리지 않는다)
    limit: int = 10  # 돌려줄 값의 수


class ValueCount(Strict):
    value: str
    count: int


class Output(Strict):
    logset: str
    field: str
    events: int  # 그 필드가 있는 프로세스 생성 이벤트의 수(`contains`를 줬다면 그 조건에 맞는 것만)
    distinct: int  # 서로 다른 값의 수
    values: list[ValueCount]  # 많이 나온 값부터


class FieldValues:
    name: ClassVar[str] = "field_values"
    description: ClassVar[str] = (
        "Count how often each value of one field occurs among the process-creation events of a "
        "log set, most frequent first. Read-only."
    )
    Input: ClassVar[type[BaseModel]] = Input
    Output: ClassVar[type[BaseModel]] = Output

    def run(self, scope: Scope, args: Any) -> BaseModel:
        """[과제 U5] 검사를 지난 입력을 받아 값을 세고 `Output`을 돌려준다."""
        raise NotImplementedError("U5는 사용자 과제다. docs/tasks/U5.md를 본다")
