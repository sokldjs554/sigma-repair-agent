"""같은 프로세스 실행이 Security와 Sysmon에 모두 남았을 때 한 번으로 세는지."""

from pathlib import Path

from sigma_repair_agent.logs.starts import count_starts, logged_twice
from sigma_repair_agent.sigma.runner import run_rule
from tests.logs_helper import event_xml, make_store, process, rule

TOOL = r"C:\Windows\tool.exe"


def security(pid: str, image: str, record_id: int, at: str = "2026-01-01T00:00:00Z") -> str:
    # 4688의 ProcessId는 부모의 번호다. 새 프로세스의 번호는 NewProcessId에 있다.
    fields: dict[str, str | None] = {
        "NewProcessId": pid,
        "NewProcessName": image,
        "ProcessId": "0x4",
    }
    text = event_xml(
        4688,
        fields,
        channel="Security",
        record_id=record_id,
        provider="Microsoft-Windows-Security-Auditing",
    )
    return text.replace("2026-01-01T00:00:00Z", at)


def hits(store: Path) -> list[int]:
    found = run_rule(rule("  selection:\n    Image|endswith: .exe\n  condition: selection"), store)
    return [m.event_row for m in found.matches]


def test_one_start_in_both_logs_is_counted_once(tmp_path: Path) -> None:
    events = [process(TOOL, "tool", 1, ProcessId="16"), security("0x10", TOOL.upper(), 2)]
    rows = hits(make_store(tmp_path, events))
    assert len(rows) == 2
    assert count_starts(tmp_path / "store.sqlite", rows) == 1


def test_starts_that_are_not_clearly_the_same_are_counted_apart(tmp_path: Path) -> None:
    events = [
        process(TOOL, "tool", 1, ProcessId="16"),
        security("0x11", TOOL, 2),  # 번호가 다르다
        security("0x10", r"C:\Windows\other.exe", 3),  # 실행 파일이 다르다
        security("0x10", TOOL, 4, at="2026-01-01T00:01:00Z"),  # 번호가 나중에 다시 쓰였다
        security("없음", TOOL, 5),  # 번호를 읽을 수 없다
    ]
    store = make_store(tmp_path, events)
    rows = hits(store)
    assert len(rows) == 5 and count_starts(store, rows) == 5


def test_one_sysmon_event_answers_for_one_security_event_only(tmp_path: Path) -> None:
    events = [
        process(TOOL, "tool", 1, ProcessId="16"),
        security("0x10", TOOL, 2),
        security("0x10", TOOL, 3, at="2026-01-01T00:00:01Z"),
    ]
    store = make_store(tmp_path, events)
    assert count_starts(store, hits(store)) == 2


def test_a_security_event_counts_when_its_sysmon_event_did_not_match(tmp_path: Path) -> None:
    events = [process(TOOL, "tool", 1, ProcessId="16"), security("0x10", TOOL, 2)]
    store = make_store(tmp_path, events)
    assert len(logged_twice(store)) == 1
    only = hits(store)[1:]
    assert len(only) == 1 and count_starts(store, only) == 1
    assert count_starts(store, []) == 0
