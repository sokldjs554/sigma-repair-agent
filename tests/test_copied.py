"""수정안이 놓친 이벤트의 값을 그대로 옮겨 적었는지 찾는 검사."""

from pathlib import Path

import pytest

from sigma_repair_agent.repair.copied import added_values
from sigma_repair_agent.sigma.runner import run_rule
from tests.logs_helper import make_store, process, rule

SYSTEM = "C:\\Windows\\System32\\"
BEFORE = rule(
    "  selection:\n    Image|endswith: '\\net.exe'\n    CommandLine|contains: '/delete'\n"
    "  condition: selection"
)


@pytest.fixture
def check(tmp_path: Path):  # type: ignore[no-untyped-def]
    """기록 1은 예전 공격, 기록 2는 이름을 바꾸고 따옴표를 끼운 놓친 공격이다."""
    store = make_store(
        tmp_path,
        [
            process(SYSTEM + "net.exe", "net use /delete", 1, OriginalFileName="net.exe"),
            process(SYSTEM + "hostsvc.exe", 'net use /de"le"te', 2, OriginalFileName="net.exe"),
        ],
    )
    sha = {m.record_id: m.file_sha256 for m in run_rule(ALL, store).matches}

    def run(detection: str) -> dict[tuple[str, str], bool | None]:
        after = rule(detection)
        found = added_values(
            BEFORE, after, lambda text: run_rule(text, store), {(sha[2], 2)}, {(sha[1], 1)}
        )
        return {(a.key, a.value): a.copied for a in found}

    return run


ALL = rule("  selection:\n    Image|endswith: '.exe'\n  condition: selection")


def test_the_renamed_file_from_the_missed_event_is_copied(check) -> None:  # type: ignore[no-untyped-def]
    found = check(
        "  selection:\n    Image|endswith:\n      - '\\net.exe'\n      - '\\hostsvc.exe'\n"
        "    CommandLine|contains: '/delete'\n  condition: selection"
    )
    assert found == {("Image|endswith", "\\hostsvc.exe"): True}


def test_the_recorded_original_name_is_not_copied(check) -> None:  # type: ignore[no-untyped-def]
    found = check(
        "  selection:\n    OriginalFileName: 'net.exe'\n    CommandLine|contains: '/delete'\n"
        "  condition: selection"
    )
    assert found == {("OriginalFileName", "net.exe"): False}


def test_one_branch_of_a_regex_can_be_copied(check) -> None:  # type: ignore[no-untyped-def]
    found = check("  selection:\n    CommandLine|re: '/delete|/de\"le\"te'\n  condition: selection")
    assert found == {
        ("CommandLine|re", "/delete"): False,
        ("CommandLine|re", '/de"le"te'): True,
    }


def test_a_regex_that_allows_quotes_is_not_copied(check) -> None:  # type: ignore[no-untyped-def]
    found = check(
        '  selection:\n    CommandLine|re: \'/"?d"?e"?l(e|"e)"?t"?e\'\n  condition: selection'
    )
    assert list(found.values()) == [False]


def test_each_value_of_an_all_list_is_looked_at(check) -> None:  # type: ignore[no-untyped-def]
    found = check(
        "  selection:\n    CommandLine|contains|all:\n      - 'use'\n      - 'de\"le'\n"
        "  condition: selection"
    )
    assert found == {
        ("CommandLine|contains", "use"): False,
        ("CommandLine|contains", 'de"le'): True,
    }


def test_a_value_that_cannot_be_run_alone_says_so(check) -> None:  # type: ignore[no-untyped-def]
    found = check("  selection:\n    CommandLine|re: '/de('\n  condition: selection")
    assert found == {("CommandLine|re", "/de("): None}


def test_an_added_exclusion_must_match_something_in_the_logs(check) -> None:  # type: ignore[no-untyped-def]
    base = "  selection:\n    Image|endswith: '\\net.exe'\n    CommandLine|contains: '/delete'\n"
    found = check(
        base + "  skip:\n    CommandLine|contains:\n      - 'net use'\n      - 'net view'\n"
        "  condition: selection and not skip"
    )
    assert found == {
        ("skip / CommandLine|contains", "net use"): False,
        ("skip / CommandLine|contains", "net view"): None,
    }


def test_a_group_named_filter_is_still_checked_when_it_is_what_the_rule_looks_for(check) -> None:  # type: ignore[no-untyped-def]
    found = check("  filter_x:\n    Image|endswith: '\\hostsvc.exe'\n  condition: filter_x")
    assert found == {("Image|endswith", "\\hostsvc.exe"): True}


def test_a_value_the_rule_already_had_is_not_reported(check) -> None:  # type: ignore[no-untyped-def]
    assert check("  selection:\n    Image|endswith: '\\net.exe'\n  condition: selection") == {}


def test_a_regex_that_allows_only_the_places_it_saw_counts_as_copied(tmp_path: Path) -> None:
    """놓친 이벤트의 따옴표는 `de"le"te`에 있다. 예전 공격에는 따옴표가 없다."""
    store = make_store(
        tmp_path,
        [
            process(SYSTEM + "net.exe", "net use /delete", 1),
            process(SYSTEM + "net.exe", 'net use /de"le"te', 2),
        ],
    )
    sha = {m.record_id: m.file_sha256 for m in run_rule(ALL, store).matches}

    def look(pattern: str, check_options: bool = True) -> tuple[bool | None, bool]:
        (found,) = added_values(
            BEFORE,
            rule(f"  selection:\n    CommandLine|re: '{pattern}'\n  condition: selection"),
            lambda text: run_rule(text, store),
            {(sha[2], 2)},
            {(sha[1], 1)},
            check_options=check_options,
        )
        assert found.value == pattern
        return found.copied, found.seen_places_only

    assert look('/de"?le"?te') == (True, True)
    assert look('/de"*le"*te') == (True, True)
    assert look('/de(?:")?le["^]?te') == (True, True)
    # 보지 않은 자리까지 허용했다
    assert look('/"?d"?e"?l"?e"?t"?e') == (False, False)
    # 없어도 되는 부분이 있지만 예전 공격에도 그대로 있다
    assert look("net\\s*use\\s+/de.*te") == (False, False)
    # 정규식으로 썼을 뿐 그대로 옮긴 것은 전부터 걸렸다
    assert look('/de"le"te') == (True, False)
    # 2판까지의 기준에서는 보지 않는다
    assert look('/de"?le"?te', check_options=False) == (False, False)
