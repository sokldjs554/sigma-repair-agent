"""읽기 전용 도구의 틀: 입력과 출력의 검사, 볼 수 있는 것의 제한, MCP로 불렀을 때."""

import asyncio
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, ClassVar

import pytest
from mcp import Client
from pydantic import BaseModel, Field

from sigma_repair_agent.data.manifest import sha256_of
from sigma_repair_agent.repair.proposal import REPAIR_FIELDS
from sigma_repair_agent.tools.base import LogSet, Scope, Strict, ToolError, call, reading, spec
from sigma_repair_agent.tools.mcp_server import build_server
from sigma_repair_agent.tools.registry import TOOLS, call_tool
from tests.logs_helper import event_xml, make_store, process

NET, CMD = "C:\\Windows\\System32\\net.exe", "C:\\Windows\\System32\\cmd.exe"


def store(tmp_path: Path, name: str = "logs") -> Path:
    events = [
        process(NET, "net user evil /add", 1, OriginalFileName="net.exe", User="CORP\\alice"),
        process(NET, "net view", 2, OriginalFileName="net.exe", User="CORP\\bob"),
        process(CMD, "cmd /c whoami", 3, OriginalFileName="Cmd.Exe", User="CORP\\alice"),
        process(CMD, "CMD /C dir 100%_done", 4, OriginalFileName="Cmd.Exe", User="CORP\\alice"),
        # 프로세스 생성이 아닌 이벤트(네트워크 연결). 도구는 세지 않는다.
        event_xml(3, {"Image": NET, "DestinationIp": "10.0.0.1"}, record_id=5),
    ]
    return make_store(tmp_path, events, name=name)


def scope(tmp_path: Path, **more: Any) -> Scope:
    return Scope(logsets={"logs": LogSet(store(tmp_path))}, fields=REPAIR_FIELDS, **more)


def search(scope_: Scope, **arguments: Any) -> dict[str, Any]:
    return call_tool(scope_, "search_events", arguments)


def where(field: str, op: str, value: str) -> list[dict[str, str]]:
    return [{"field": field, "op": op, "value": value}]


# --- search_events ----------------------------------------------------------------------------


def test_search_counts_and_returns_matching_process_events(tmp_path: Path) -> None:
    s = scope(tmp_path)
    found = search(s, logset="logs", where=where("Image", "endswith", "\\NET.EXE"))
    assert found["matched"] == 2  # 네트워크 연결 이벤트는 같은 Image여도 세지 않는다
    assert [e["record_id"] for e in found["events"]] == [1, 2]
    assert found["events"][0]["fields"] == {
        "Image": NET,
        "OriginalFileName": "net.exe",
        "CommandLine": "net user evil /add",
    }
    both = [*where("Image", "endswith", "cmd.exe"), *where("CommandLine", "startswith", "cmd /c")]
    assert search(s, logset="logs", where=both, limit=1)["matched"] == 2
    assert len(search(s, logset="logs", where=both, limit=1)["events"]) == 1
    assert (
        search(s, logset="logs", where=where("OriginalFileName", "equals", "CMD.EXE"))["matched"]
        == 2
    )
    # SQL에서 뜻이 있는 글자도 글자 그대로 찾는다.
    assert (
        search(s, logset="logs", where=where("CommandLine", "contains", "100%_done"))["matched"]
        == 1
    )
    assert search(s, logset="logs", where=where("CommandLine", "contains", "%"))["matched"] == 1
    assert (
        search(s, logset="logs", where=where("CommandLine", "contains", "' OR 1=1 --"))["matched"]
        == 0
    )


@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        ({"logset": "other", "where": where("Image", "contains", "x")}, "not_allowed"),
        ({"logset": "logs", "where": where("User", "contains", "alice")}, "not_allowed"),
        ({"logset": "logs", "where": where("Image') OR 1=1 --", "contains", "x")}, "not_allowed"),
        ({"logset": "logs", "where": where("Image", "regex", "x")}, "invalid_input"),
        ({"logset": "logs", "where": []}, "invalid_input"),
        ({"logset": "logs", "where": where("Image", "contains", "x") * 5}, "invalid_input"),
        (
            {"logset": "logs", "where": where("Image", "contains", "x"), "limit": 500},
            "invalid_input",
        ),
        (
            {"logset": "logs", "where": where("Image", "contains", "x"), "limit": "5"},
            "invalid_input",
        ),
        ({"logset": "logs", "where": where("Image", "contains", "x" * 5000)}, "invalid_input"),
        (
            {"logset": "logs", "where": where("Image", "contains", "x"), "sql": "DROP"},
            "invalid_input",
        ),
        ({"logset": "logs"}, "invalid_input"),
        ("not json", "invalid_input"),
        ("[1, 2]", "invalid_input"),
    ],
)
def test_input_outside_the_schema_or_the_scope_is_refused(
    tmp_path: Path, arguments: Any, code: str
) -> None:
    s = scope(tmp_path)
    before = sha256_of(s.logsets["logs"].store)
    with pytest.raises(ToolError) as refused:
        call_tool(s, "search_events", arguments)
    assert refused.value.code == code
    assert sha256_of(s.logsets["logs"].store) == before


def test_fields_outside_the_scope_are_not_shown_either(tmp_path: Path) -> None:
    narrow = Scope(logsets={"logs": LogSet(store(tmp_path))}, fields=frozenset({"Image"}))
    found = search(narrow, logset="logs", where=where("Image", "endswith", "net.exe"))
    assert all(set(e["fields"]) == {"Image"} for e in found["events"])
    text = json.dumps(found)
    assert "alice" not in text and "evil" not in text


def test_a_log_set_can_be_limited_to_some_of_its_files(tmp_path: Path) -> None:
    one = tmp_path / "one.xml"
    two = tmp_path / "two.xml"
    one.write_text(process(NET, "net user first /add", 1) + "\n", encoding="utf-8")
    two.write_text(process(NET, "net user second /add", 1) + "\n", encoding="utf-8")
    from sigma_repair_agent.logs.store import build_store

    target = tmp_path / "both.sqlite"
    build_store([one, two], target, name="both")
    only_first = Scope(
        logsets={"logs": LogSet(target, frozenset({sha256_of(one)}))}, fields=REPAIR_FIELDS
    )
    found = search(only_first, logset="logs", where=where("CommandLine", "contains", "net user"))
    assert found["matched"] == 1 and "first" in found["events"][0]["fields"]["CommandLine"]
    hits = call_tool(
        only_first,
        "test_detection",
        {"detection": {"sel": {"CommandLine|contains": "net user"}, "condition": "sel"}},
    )
    assert hits["results"] == [{"logset": "logs", "status": "ok", "matches": 1}]


# --- test_detection ---------------------------------------------------------------------------


def test_a_draft_detection_is_run_on_every_log_set(tmp_path: Path) -> None:
    s = scope(tmp_path)
    detection = {
        "sel": {"Image|endswith": "\\net.exe", "CommandLine|contains": "/add"},
        "condition": "sel",
    }
    assert call_tool(s, "test_detection", {"detection": detection}) == {
        "status": "ok",
        "reason": "",
        "results": [{"logset": "logs", "status": "ok", "matches": 1}],
    }
    broken = call_tool(
        s, "test_detection", {"detection": {"sel": {"Image": "x"}, "condition": "nope"}}
    )
    assert broken["status"] == "invalid_rule" and broken["reason"]
    for bad, code in (
        ({"sel": {"User|contains": "alice"}, "condition": "sel"}, "not_allowed"),
        ({"sel": {"Image": "x"}}, "invalid_input"),
        ({"sel": {"Image": "x" * 9000}, "condition": "sel"}, "invalid_input"),
    ):
        with pytest.raises(ToolError) as refused:
            call_tool(s, "test_detection", {"detection": bad})
        assert refused.value.code == code


# --- 틀 ---------------------------------------------------------------------------------------


def test_the_connection_tools_get_can_only_read(tmp_path: Path) -> None:
    logset = scope(tmp_path).logsets["logs"]
    before = sha256_of(logset.store)
    for statement in (
        "DELETE FROM event",
        "UPDATE event SET data = '{}'",
        "INSERT INTO meta VALUES ('x', 'y')",
        "DROP TABLE event",
        "CREATE TABLE t (x)",
        "ATTACH DATABASE ':memory:' AS other",
        "PRAGMA journal_mode = WAL",
    ):
        with reading(logset) as db, pytest.raises(sqlite3.DatabaseError):
            db.execute(statement)
    with reading(logset) as db:
        assert db.execute("SELECT count(*) FROM event").fetchone() == (5,)
    assert sha256_of(logset.store) == before


def test_a_lookup_that_runs_too_long_is_stopped(tmp_path: Path) -> None:
    logset = scope(tmp_path).logsets["logs"]
    # 이벤트 다섯 건을 열네 번 곱한다. 끝까지 두면 몇 시간이 걸린다.
    slow = "SELECT count(*) FROM " + ", ".join(f"event e{n}" for n in range(14))
    with pytest.raises(ToolError, match="too long"), reading(logset, timeout_s=0.2) as db:
        db.execute(slow).fetchone()
    # 스스로를 다시 부르는 질의는 읽기 전용 연결에서 아예 허용하지 않는다.
    endless = (
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n"
    )
    with reading(logset) as db, pytest.raises(sqlite3.DatabaseError):
        db.execute(endless).fetchone()


class _TooMuch:
    """약속한 한도보다 많이 돌려주는 도구."""

    class Input(Strict):
        n: int = Field(ge=0, le=100)

    class Output(Strict):
        rows: list[int] = Field(max_length=3)

    name: ClassVar[str] = "too_much"
    description: ClassVar[str] = "returns n rows"

    def run(self, scope_: Scope, args: Any) -> BaseModel:
        return self.Output.model_construct(rows=list(range(args.n)))


def test_a_result_outside_the_promised_limits_is_not_passed_on(tmp_path: Path) -> None:
    s = scope(tmp_path)
    assert call(_TooMuch(), s, {"n": 3}) == {"rows": [0, 1, 2]}
    with pytest.raises(ToolError) as refused:
        call(_TooMuch(), s, {"n": 4})
    assert refused.value.code == "invalid_output"


def test_an_unknown_tool_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ToolError) as refused:
        call_tool(scope(tmp_path), "delete_everything", {})
    assert refused.value.code == "not_allowed"


def test_every_tool_describes_its_input_for_the_model() -> None:
    names = [tool.name for tool in TOOLS]
    assert names == ["search_events", "field_values", "test_detection"]
    for tool in TOOLS:
        described = spec(tool)
        assert described["parameters"]["type"] == "object" and described["description"]
        assert described["parameters"].get("additionalProperties") is False
        assert "read-only" in tool.description.lower()


# --- MCP --------------------------------------------------------------------------------------


def test_the_same_tools_answer_over_mcp_with_the_same_checks(tmp_path: Path) -> None:
    s = scope(tmp_path)
    before = hashlib.sha256(s.logsets["logs"].store.read_bytes()).hexdigest()

    async def session() -> None:
        async with Client(build_server(s)) as client:
            listed = (await client.list_tools()).tools
            assert [t.name for t in listed] == [t.name for t in TOOLS]
            assert all(t.annotations and t.annotations.read_only_hint for t in listed)

            arguments = {"logset": "logs", "where": where("Image", "endswith", "net.exe")}
            found = await client.call_tool("search_events", arguments)
            assert not found.is_error
            assert found.structured_content == call_tool(s, "search_events", arguments)

            for bad in (
                {"logset": "logs", "where": where("User", "contains", "alice")},
                {"logset": "logs", "where": where("Image", "contains", "x"), "limit": 9999},
                {"logset": "elsewhere", "where": where("Image", "contains", "x")},
            ):
                refused = await client.call_tool("search_events", bad)
                assert refused.is_error and refused.structured_content is None
                assert "alice" not in refused.content[0].text
            unknown = await client.call_tool("drop_tables", {})
            assert unknown.is_error

    asyncio.run(session())
    assert hashlib.sha256(s.logsets["logs"].store.read_bytes()).hexdigest() == before
