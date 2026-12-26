import hashlib
import io
import urllib.request
from pathlib import Path

import pytest

from sigma_repair_agent.data.manifest import ChecksumMismatch
from sigma_repair_agent.evalset.recordings import (
    Recording,
    RecordingsMismatch,
    cached,
    check_regression,
    closeness,
    extract_process_events,
    fetch,
    list_recordings,
    withhold_from_dev,
)
from sigma_repair_agent.logs.readers import ReadReport, read_log
from sigma_repair_agent.logs.store import build_store
from sigma_repair_agent.sigma.runner import run_rule
from tests.logs_helper import process, rule

SYSMON = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
A, B = "a" * 64, "b" * 64


def pointer(sha256: str, size: int = 10) -> str:
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{sha256}\nsize {size}\n"


def describe(root: Path, technique: str, folder: str, datasets: list[tuple[str, str, str]]) -> None:
    """녹화 폴더 하나를 만든다. `datasets`는 (파일 이름, source, 파일 내용)이다."""
    where = root / "datasets" / "attack_techniques" / technique / folder
    where.mkdir(parents=True)
    lines = ["datasets:"]
    for name, source, content in datasets:
        (where / name).write_text(content, encoding="utf-8")
        lines += [
            f"- name: {name}",
            f"  path: /datasets/attack_techniques/{technique}/{folder}/{name}",
            f"  source: {source}",
        ]
    (where / f"{folder}.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_only_described_windows_sysmon_recordings_are_listed(tmp_path: Path) -> None:
    describe(
        tmp_path,
        "T1003.001",
        "atomic",
        [
            ("windows-sysmon.log", SYSMON, pointer(A, 123)),
            ("windows-security.log", "XmlWinEventLog:Security", pointer("c" * 64)),
            ("sysmon_linux.log", "Syslog:Linux-Sysmon/Operational", pointer("d" * 64)),
            ("inline.log", SYSMON, "<Event>저장소에 그대로 든 작은 파일</Event>"),
        ],
    )
    # 같은 내용이 다른 기법 폴더에도 있으면 녹화 하나로 세고 기법을 둘 다 적는다.
    describe(tmp_path, "T1059", "copy", [("windows-sysmon.log", SYSMON, pointer(A, 123))])
    # 설명 파일이 저장소 밖을 가리키면 무시한다.
    outside = tmp_path / "datasets" / "attack_techniques" / "T1" / "x"
    outside.mkdir(parents=True)
    (outside / "x.yml").write_text(
        f"datasets:\n- path: /datasets/attack_techniques/T1/x/../../../../etc/passwd\n"
        f"  source: {SYSMON}\n",
        encoding="utf-8",
    )
    assert list_recordings(tmp_path) == [
        Recording(
            "datasets/attack_techniques/T1003.001/atomic/windows-sysmon.log",
            ("T1003.001", "T1059"),
            A,
            123,
        )
    ]


def test_closeness_compares_techniques() -> None:
    assert closeness(["T1059.001"], ["T1059.001", "T1003"]) == "same"
    assert closeness(["T1059.001"], ["T1059.003"]) == "parent"
    assert closeness(["T1059.001"], ["T1059"]) == "parent"
    assert closeness(["T1059.001"], ["T1105"]) == "other"


EVENT = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Microsoft-Windows-Sysmon'/>{event_id}<EventRecordID>{n}</EventRecordID>"
    "<Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData>"
    "<Data Name='CommandLine'>{command}</Data></EventData></Event>"
)


def test_only_process_creation_events_are_copied_unchanged(tmp_path: Path) -> None:
    events = [
        EVENT.format(event_id="<EventID>1</EventID>", n=1, command="whoami"),
        EVENT.format(event_id="<EventID>11</EventID>", n=2, command="-"),
        EVENT.format(event_id="<EventID Qualifiers=''> 4688 </EventID>", n=3, command="net user"),
        EVENT.format(event_id="<EventID>10</EventID>", n=4, command="-"),
        EVENT.format(event_id="<EventID>1</EventID>", n=5, command="echo a\necho b"),  # 여러 줄
    ]
    source, target = tmp_path / "raw.log", tmp_path / "process.xml"
    source.write_text("앞에 붙은 글자 " + "\n".join(events) + "\n", encoding="utf-8")
    assert extract_process_events(source, target) == 3
    copied = list(read_log(target, ReadReport()))
    assert [(e.record_id, e.fields["CommandLine"]) for e in copied] == [
        (1, "whoami"),
        (3, "net user"),
        (5, "echo a\necho b"),
    ]


def test_recordings_scored_on_test_items_are_not_used_for_practice() -> None:
    hits = {"dev1": {A: 2, B: 1}, "dev2": {B: 4}, "eval1": {A: 7}}
    splits = {"dev1": "dev", "dev2": "dev", "eval1": "eval"}
    kept, withheld = withhold_from_dev(hits, splits)
    assert kept == {"dev1": {B: 1}, "dev2": {B: 4}, "eval1": {A: 7}}
    assert withheld == 1


def test_a_download_that_differs_from_the_index_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = b"<Event>recorded</Event>"
    asked: list[str] = []

    def fake_urlopen(url: str, timeout: float) -> io.BytesIO:
        asked.append(url)
        return io.BytesIO(body)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    good = Recording(
        "datasets/attack_techniques/T1/x/a b.log", ("T1",), hashlib.sha256(body).hexdigest(), 23
    )
    paths = fetch([good], "https://github.com/splunk/attack_data", "c" * 40, tmp_path)
    assert paths == [cached(good, tmp_path)] and paths[0].read_bytes() == body
    assert asked == [
        "https://media.githubusercontent.com/media/splunk/attack_data/"
        + "c" * 40
        + "/datasets/attack_techniques/T1/x/a%20b.log"
    ]
    # 이미 받은 것은 다시 받지 않는다.
    fetch([good], "https://github.com/splunk/attack_data", "c" * 40, tmp_path)
    assert len(asked) == 1

    bad = Recording("datasets/attack_techniques/T1/x/b.log", ("T1",), A, 23)
    with pytest.raises(ChecksumMismatch):
        fetch([bad], "https://github.com/splunk/attack_data", "c" * 40, tmp_path)
    assert not cached(bad, tmp_path).exists() and not list(tmp_path.glob("*.part"))


def test_a_pair_is_kept_only_if_every_earlier_event_is_still_caught(tmp_path: Path) -> None:
    logs = {
        A: [process("C:\\x\\net.exe", "net user", 1), process("C:\\x\\net.exe", "net view", 2)],
        B: [process("C:\\x\\net.exe", "net user /add", 1), process("C:\\x\\cmd.exe", "cmd", 2)],
    }
    for name, events in logs.items():
        (tmp_path / f"{name}.xml").write_text("\n".join(events) + "\n", encoding="utf-8")
    store = tmp_path / "process.sqlite"
    build_store([tmp_path / f"{A}.xml", tmp_path / f"{B}.xml"], store, name="recordings")
    expected = [
        {"recording": "a.log", "sha256": A, "closeness": "same", "events": 2},
        {"recording": "b.log", "sha256": B, "closeness": "other", "events": 1},
    ]
    original = run_rule(rule("  sel:\n    Image|endswith: '\\net.exe'\n  condition: sel"), store)

    def after(detection: str) -> list[tuple[str, int, int, bool]]:
        kept = check_regression(expected, original, run_rule(rule(detection), store))
        return [(k.closeness, k.events, k.lost, k.kept) for k in kept]

    # 더 넓힌 룰은 전부 그대로 잡는다.
    assert after("  sel:\n    Image|endswith: '.exe'\n  condition: sel") == [
        ("same", 2, 0, True),
        ("other", 1, 0, True),
    ]
    # 좁힌 룰은 첫 녹화의 이벤트 하나를 놓친다. 하나만 놓쳐도 그 쌍은 잃은 것이다.
    assert after("  sel:\n    CommandLine|contains: 'user'\n  condition: sel") == [
        ("same", 2, 1, False),
        ("other", 1, 0, True),
    ]
    # 돌릴 수 없는 룰은 통과가 아니다.
    assert after("  sel:\n    Image|re: '('\n  condition: sel") == [
        ("same", 2, 2, False),
        ("other", 1, 1, False),
    ]
    # 저장소가 보고서와 다르면 재지 않는다.
    wrong = [{**expected[0], "events": 3}]
    with pytest.raises(RecordingsMismatch):
        check_regression(wrong, original, original)
