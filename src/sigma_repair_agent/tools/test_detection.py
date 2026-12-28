"""도구: 조건(detection)을 써서 로그 묶음마다 몇 건이 걸리는지 본다. 룰을 바꾸지는 않는다."""

import json
from typing import Annotated, Any, ClassVar

import yaml
from pydantic import BaseModel, Field, StringConstraints

from sigma_repair_agent.repair.proposal import detection_fields
from sigma_repair_agent.sigma.runner import Status, run_rule
from sigma_repair_agent.tools.base import Scope, Strict, ToolError

DETECTION_CHARS = 8000
REASON_CHARS = 300
# 끼워 넣을 룰이 없을 때 쓰는 틀. 프로세스 생성 이벤트를 보는 룰이다.
SKELETON = "title: draft\nlogsource:\n  product: windows\n  category: process_creation\n"

Name = Annotated[str, StringConstraints(min_length=1, max_length=40)]


class Input(Strict):
    detection: dict[str, Any] = Field(
        description="A Sigma `detection` map: named selections and one `condition`."
    )


class Hits(Strict):
    logset: Name
    status: Name
    matches: int = Field(ge=0)


class Output(Strict):
    status: Name = Field(description="`ok` when the detection ran on every log set.")
    reason: Annotated[str, StringConstraints(max_length=REASON_CHARS)]
    results: list[Hits] = Field(max_length=16)


class TestDetection:
    __test__ = False  # pytest가 이름만 보고 테스트로 모으지 않게 한다

    name: ClassVar[str] = "test_detection"
    description: ClassVar[str] = (
        "Run a draft `detection` on every log set and return how many events it matches in "
        "each. Nothing is changed. Read-only."
    )
    Input: ClassVar[type[BaseModel]] = Input
    Output: ClassVar[type[BaseModel]] = Output

    def run(self, scope: Scope, args: Any) -> BaseModel:
        assert isinstance(args, Input)
        if len(json.dumps(args.detection, ensure_ascii=False)) > DETECTION_CHARS:
            raise ToolError("invalid_input", "the detection is too long")
        if not isinstance(args.detection.get("condition"), str):
            raise ToolError("invalid_input", "the detection needs a `condition` written as text")
        rule = yaml.safe_load(scope.rule or SKELETON)
        rule["detection"] = args.detection
        hidden = sorted(detection_fields(rule) - scope.fields)
        if hidden:
            # 시험해 보는 조건으로도 볼 수 없는 필드의 값을 알아낼 수 없게 한다.
            raise ToolError(
                "not_allowed", f"the detection tests fields that cannot be read: {hidden}"
            )
        text = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=1000)
        results, status, reason = [], Status.OK, ""
        for name in sorted(scope.logsets):
            logset = scope.logsets[name]
            result = scope.run(text, logset.store) if scope.run else run_rule(text, logset.store)
            matches = [
                m for m in result.matches if logset.files is None or m.file_sha256 in logset.files
            ]
            results.append(Hits(logset=name, status=result.status.value, matches=len(matches)))
            if result.status is not Status.OK and status is Status.OK:
                status, reason = result.status, result.reason[:REASON_CHARS]
        return Output(status=status.value, reason=reason, results=results)
