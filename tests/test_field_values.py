"""U5(필드 값 조회 도구)가 지켜야 할 것.

값의 한도를 얼마로 할지, 질의를 어떻게 쓸지는 정하지 않는다. 어떻게 정하든 지켜야 하는 것만
적었다. `FieldValues.run`을 구현하기 전에는 xfail로 표시된다.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from sigma_repair_agent.data.manifest import sha256_of
from sigma_repair_agent.logs.store import build_store
from sigma_repair_agent.repair.proposal import REPAIR_FIELDS
from sigma_repair_agent.tools.base import LogSet, Scope, ToolError
from sigma_repair_agent.tools.registry import call_tool
from tests.logs_helper import event_xml, process

RESULT_CHARS = 4000  # 에이전트가 조회 결과 하나를 대화에 넣는 한도(agent.graph.RESULT_CHARS)
NET, CMD = "C:\\Windows\\System32\\net.exe", "C:\\Windows\\System32\\cmd.exe"


def logs(tmp_path: Path) -> tuple[Path, Path, Path]:
    """로그 파일 둘과, 둘을 함께 담은 저장소."""
    first = [
        process(NET, "net user evil /add", 1, OriginalFileName="net.exe", User="CORP\\alice"),
        process(NET, "net view", 2, OriginalFileName="net.exe", User="CORP\\bob"),
        process(NET, "net use", 3, OriginalFileName="net.exe", User="CORP\\bob"),
        process(CMD, "cmd /c whoami", 4, OriginalFileName="Cmd.Exe", User="CORP\\alice"),
        process(CMD, "cmd /c dir 100%_done", 5, OriginalFileName="Cmd.Exe", User="CORP\\alice"),
        process("C:\\Tools\\100x.exe", "100x", 6),  # OriginalFileName이 없는 이벤트
        # 프로세스 생성이 아닌 이벤트. 세지 않는다.
        event_xml(3, {"Image": NET, "DestinationIp": "10.0.0.1"}, record_id=7),
        event_xml(3, {"Image": NET, "DestinationIp": "10.0.0.2"}, record_id=8),
    ]
    second = [process("C:\\Temp\\later.exe", "later", 1, OriginalFileName="later.exe")]
    one, two = tmp_path / "one.xml", tmp_path / "two.xml"
    one.write_text("\n".join(first) + "\n", encoding="utf-8")
    two.write_text("\n".join(second) + "\n", encoding="utf-8")
    target = tmp_path / "logs.sqlite"
    build_store([one, two], target, name="logs")
    return one, two, target


def scope(tmp_path: Path, fields: frozenset[str] = REPAIR_FIELDS) -> Scope:
    one, _, target = logs(tmp_path)
    # 저장소에는 파일이 둘이지만, 볼 수 있는 것은 첫 파일뿐이다.
    return Scope(logsets={"logs": LogSet(target, frozenset({sha256_of(one)}))}, fields=fields)


def values(scope_: Scope, **arguments: Any) -> dict[str, Any]:
    try:
        return call_tool(scope_, "field_values", {"logset": "logs", **arguments})
    except ToolError as error:
        if error.code == "not_implemented":
            pytest.xfail("U5는 사용자 과제이고 아직 구현 전이다")
        raise


def counts(result: dict[str, Any]) -> list[tuple[str, int]]:
    return [(row["value"], row["count"]) for row in result["values"]]


def refused(scope_: Scope, **arguments: Any) -> str:
    """도구가 거절해야 하는 호출. 거절한 종류를 돌려준다."""
    before = sha256_of(scope_.logsets["logs"].store)
    try:
        call_tool(scope_, "field_values", arguments)
    except ToolError as error:
        if error.code == "not_implemented":
            pytest.xfail("U5는 사용자 과제이고 아직 구현 전이다")
        assert sha256_of(scope_.logsets["logs"].store) == before
        return error.code
    raise AssertionError(f"거절하지 않았다: {arguments}")


def test_values_are_counted_most_frequent_first(tmp_path: Path) -> None:
    result = values(scope(tmp_path), field="Image")
    assert counts(result) == [(NET, 3), (CMD, 2), ("C:\\Tools\\100x.exe", 1)]
    assert (result["logset"], result["field"]) == ("logs", "Image")
    assert (result["events"], result["distinct"]) == (6, 3)


def test_only_process_creation_events_are_counted(tmp_path: Path) -> None:
    """같은 Image를 가진 네트워크 연결 이벤트가 둘 있다. 그것까지 세면 5가 나온다."""
    assert dict(counts(values(scope(tmp_path), field="Image")))[NET] == 3


def test_events_without_the_field_are_not_counted(tmp_path: Path) -> None:
    result = values(scope(tmp_path), field="OriginalFileName")
    assert counts(result) == [("net.exe", 3), ("Cmd.Exe", 2)]
    assert (result["events"], result["distinct"]) == (5, 2)


def test_files_outside_the_scope_are_not_counted(tmp_path: Path) -> None:
    """저장소의 둘째 파일은 볼 수 없는 로그다(에이전트에서는 아직 오지 않은 회차의 로그)."""
    s = scope(tmp_path)
    assert "later" not in json.dumps(values(s, field="Image", limit=10))
    assert values(s, field="Image", contains="later")["events"] == 0


def test_contains_keeps_only_matching_values_and_ignores_case(tmp_path: Path) -> None:
    s = scope(tmp_path)
    result = values(s, field="OriginalFileName", contains="CMD")
    assert counts(result) == [("Cmd.Exe", 2)]
    assert (result["events"], result["distinct"]) == (2, 1)
    assert values(s, field="OriginalFileName", contains="nothing-like-this")["values"] == []


def test_contains_is_matched_as_plain_text(tmp_path: Path) -> None:
    """`%`와 `_`는 SQL의 LIKE에서 "아무 글자"를 뜻한다. 여기서는 그 글자 그대로 찾아야 한다."""
    s = scope(tmp_path)
    assert counts(values(s, field="CommandLine", contains="100%_done")) == [
        ("cmd /c dir 100%_done", 1)
    ]
    assert values(s, field="CommandLine", contains="100%")["events"] == 1  # "100x"는 아니다
    assert values(s, field="CommandLine", contains="_")["events"] == 1
    assert values(s, field="CommandLine", contains="' OR '1'='1")["events"] == 0


def test_limit_caps_the_values_but_not_the_totals(tmp_path: Path) -> None:
    s = scope(tmp_path)
    result = values(s, field="Image", limit=1)
    assert counts(result) == [(NET, 3)]
    assert (result["events"], result["distinct"]) == (6, 3)
    assert len(values(s, field="CommandLine")["values"]) == 6


def test_ties_come_back_in_the_same_order_every_time(tmp_path: Path) -> None:
    s = scope(tmp_path)
    first = counts(values(s, field="CommandLine"))  # 여섯 값이 모두 한 번씩 나온다
    assert all(count == 1 for _, count in first)
    assert all(counts(values(s, field="CommandLine")) == first for _ in range(3))


def test_what_comes_back_always_fits_in_a_conversation(tmp_path: Path) -> None:
    """값이 아주 길고 종류가 많아도, 돌려주는 것은 에이전트가 대화에 넣을 수 있는 길이여야 한다."""
    long_events = [
        process(NET, f"net {index} " + "x" * 3000, index, OriginalFileName="net.exe")
        for index in range(1, 61)
    ]
    log = tmp_path / "long.xml"
    log.write_text("\n".join(long_events) + "\n", encoding="utf-8")
    target = tmp_path / "long.sqlite"
    build_store([log], target, name="long")
    s = Scope(logsets={"logs": LogSet(target)}, fields=REPAIR_FIELDS)
    for limit in (None, 1, 5):
        extra = {} if limit is None else {"limit": limit}
        result = values(s, field="CommandLine", **extra)
        assert result["distinct"] == 60 and result["events"] == 60
        assert len(json.dumps(result, ensure_ascii=False)) <= RESULT_CHARS
    # 상한보다 큰 limit은 받지 않는다. 받는다면 그 결과도 대화에 들어가는 길이여야 한다.
    try:
        biggest = call_tool(
            s, "field_values", {"logset": "logs", "field": "CommandLine", "limit": 50}
        )
    except ToolError as error:
        assert error.code == "invalid_input"
    else:
        assert len(json.dumps(biggest, ensure_ascii=False)) <= RESULT_CHARS


@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        ({"logset": "elsewhere", "field": "Image"}, "not_allowed"),
        # 계정, 장비 이름 같은 필드는 수정 과정에 보여 주지 않는다. 도구로도 읽을 수 없어야 한다.
        ({"logset": "logs", "field": "User"}, "not_allowed"),
        ({"logset": "logs", "field": "Computer"}, "not_allowed"),
        ({"logset": "logs", "field": "Image') FROM event; DROP TABLE event; --"}, "not_allowed"),
        ({"logset": "logs", "field": "Image", "limit": 0}, "invalid_input"),
        ({"logset": "logs", "field": "Image", "limit": -1}, "invalid_input"),
        ({"logset": "logs", "field": "Image", "limit": 100000}, "invalid_input"),
        ({"logset": "logs", "field": "Image", "limit": "3"}, "invalid_input"),
        ({"logset": "logs", "field": "Image", "contains": ""}, "invalid_input"),
        ({"logset": "logs", "field": "Image", "contains": "x" * 5000}, "invalid_input"),
        ({"logset": "logs", "field": "Image", "order_by": "count"}, "invalid_input"),
        ({"logset": "logs"}, "invalid_input"),
        ({"field": "Image"}, "invalid_input"),
    ],
)
def test_calls_outside_the_schema_or_the_scope_are_refused(
    tmp_path: Path, arguments: dict[str, Any], code: str
) -> None:
    assert refused(scope(tmp_path), **arguments) == code


def test_a_narrower_scope_narrows_what_can_be_read(tmp_path: Path) -> None:
    narrow = scope(tmp_path, fields=frozenset({"Image"}))
    assert counts(values(narrow, field="Image"))[0] == (NET, 3)
    assert refused(narrow, logset="logs", field="CommandLine") == "not_allowed"


def test_nothing_is_written(tmp_path: Path) -> None:
    s = scope(tmp_path)
    before = sha256_of(s.logsets["logs"].store)
    values(s, field="Image")
    values(s, field="CommandLine", contains="net", limit=2)
    assert sha256_of(s.logsets["logs"].store) == before
