from pathlib import Path

import pytest

from sigma_repair_agent.logs.events import normalize
from sigma_repair_agent.logs.readers import ReadReport, read_xml
from sigma_repair_agent.variants.mutations import KINDS, RELOCATE_POOL, RENAME_POOL, candidates
from sigma_repair_agent.variants.xmllog import SYNTHETIC_FIELD, NotRepresentable, write_checked
from tests.variants_helper import context, raw_record

REG = r"C:\Windows\System32\reg.exe"
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
REG_ADD = {
    "Image": REG,
    "CommandLine": r'reg  add "HKLM\Soft ware\Run" /v evil /d C:\Users\a\b.exe /f',
}
ORDER = {("reg", "add"): [("v", "d"), ("d", "f"), ("v", "f")]}


def lines(kind: str, fields: dict[str, str], tmp_path: Path, **kwargs: object) -> list[str]:
    ctx = context(tmp_path, **kwargs)  # type: ignore[arg-type]
    return [dict(c.changes).get("CommandLine", "") for c in candidates(kind, fields, ctx)]


def test_rename_keeps_the_folder_and_file_identity(tmp_path: Path) -> None:
    found = candidates("rename", REG_ADD, context(tmp_path))
    assert {c.pool for c in found} == {"repair", "scoring"}
    for candidate in found:
        changes = dict(candidate.changes)
        assert set(changes) == {"Image", "CommandLine"}  # 해시와 OriginalFileName은 그대로
        name = candidate.param.removeprefix("name=")
        assert changes["Image"] == rf"C:\Windows\System32\{name}.exe"
        assert changes["CommandLine"] == REG_ADD["CommandLine"].replace("reg ", name + " ", 1)


def test_rename_follows_how_the_command_was_typed(tmp_path: Path) -> None:
    full = {"Image": REG, "CommandLine": r'"C:\WINDOWS\system32\reg.exe" query HKLM'}
    (first, *_) = candidates("rename", full, context(tmp_path))
    name = first.param.removeprefix("name=")
    assert dict(first.changes)["CommandLine"] == rf'"C:\WINDOWS\system32\{name}.exe" query HKLM'
    # 명령줄 맨 앞이 이 실행 파일이 아니면 명령줄은 건드리지 않는다
    other = {"Image": REG, "CommandLine": "something else"}
    assert all(
        set(dict(c.changes)) == {"Image"} for c in candidates("rename", other, context(tmp_path))
    )


def test_relocate_needs_the_full_path_to_run(tmp_path: Path) -> None:
    for candidate in candidates("relocate", REG_ADD, context(tmp_path)):
        folder = candidate.param.removeprefix("folder=")
        changes = dict(candidate.changes)
        assert changes["Image"] == folder + "reg.exe"
        assert changes["CommandLine"].startswith(folder + "reg.exe  add ")


def test_repair_and_scoring_values_never_overlap() -> None:
    for pool in (RENAME_POOL, RELOCATE_POOL):
        assert not set(pool["repair"]) & set(pool["scoring"])


def test_option_char_uses_only_listed_characters(tmp_path: Path) -> None:
    found = lines("option_char", REG_ADD, tmp_path)
    assert r'reg  add "HKLM\Soft ware\Run" -v evil -d C:\Users\a\b.exe -f' in found
    assert r'reg  add "HKLM\Soft ware\Run" /v evil /d C:\Users\a\b.exe -f' in found
    assert all("–" not in line for line in found)


def test_script_text_after_the_command_option_is_untouched(tmp_path: Path) -> None:
    fields = {
        "Image": PS,
        "CommandLine": 'powershell -NoProfile -Command "Get-Item -Path x" -Force',
    }
    for kind in ("option_char", "option_short", "option_order"):
        for line in lines(kind, fields, tmp_path):
            assert line.endswith('"Get-Item -Path x" -Force'), line
    block = {"Image": PS, "CommandLine": r"powershell.exe & {Get-Item -Path C:\Users\a\b.txt}"}
    for kind in ("option_char", "option_short", "arg_path", "option_order"):
        assert lines(kind, block, tmp_path) == [], kind


def test_option_short_spellings_stay_unambiguous(tmp_path: Path) -> None:
    fields = {
        "Image": PS,
        "CommandLine": "powershell -NoProfile -ExecutionPolicy Bypass -Command x",
    }
    found = lines("option_short", fields, tmp_path)
    assert "powershell -NoP -ExecutionPolicy Bypass -Command x" in found
    assert "powershell -NoProfile -Ex Bypass -Command x" in found
    assert not any(line.startswith("powershell -No ") for line in found)  # -nologo와 헷갈린다
    assert not any("-C x" in line for line in found)  # "-c"는 목록에 따로 있는 이름이다


def test_path_forms_follow_the_listed_flags(tmp_path: Path) -> None:
    found = lines("arg_path", REG_ADD, tmp_path)
    assert r'reg  add "HKLM\Soft ware\Run" /v evil /d C:\Users\.\a\b.exe /f' in found
    assert r'reg  add "HKLM\Soft ware\Run" /v evil /d C:\Users/a\b.exe /f' in found
    assert not any("\\\\" in line for line in found)  # 구분자 겹치기는 목록이 허용하지 않았다
    assert not any("C:/" in line for line in found)  # 드라이브 바로 뒤는 바꾸지 않는다
    assert not any(
        "HKLM/" in line or "HKLM\\." in line for line in found
    )  # 레지스트리 키는 경로가 아니다


def test_option_order_needs_evidence_for_every_swapped_pair(tmp_path: Path) -> None:
    assert lines("option_order", REG_ADD, tmp_path) == []
    partial = lines("option_order", REG_ADD, tmp_path, pairs={("reg", "add"): [("d", "f")]})
    assert partial == [r'reg  add "HKLM\Soft ware\Run" /v evil /f /d C:\Users\a\b.exe']
    assert len(lines("option_order", REG_ADD, tmp_path, pairs=ORDER)) == 5
    repeated = {"Image": REG, "CommandLine": "reg add KEY /v a /f /v b"}
    assert lines("option_order", repeated, tmp_path, pairs=ORDER) == []


def test_nothing_is_generated_without_evidence(tmp_path: Path) -> None:
    unknown = {"Image": r"C:\tools\custom.exe", "CommandLine": r"custom /a /b C:\x\y.txt"}
    ctx = context(tmp_path, pairs=ORDER)
    for kind in ("option_char", "option_short", "arg_path", "option_order", "quote_insert"):
        assert candidates(kind, unknown, ctx) == [], kind


def test_another_programs_command_line_is_left_alone(tmp_path: Path) -> None:
    # powershell의 옵션 뒤에 reg의 명령줄이 이어진다. reg 쪽은 powershell의 근거로 바꾸지 않는다.
    carried = {"Image": REG, "CommandLine": "reg query KEY /s powershell /nologo /noprofile"}
    for kind in ("option_char", "quote_insert"):
        for line in lines(kind, carried, tmp_path):
            assert line.endswith(" powershell /nologo /noprofile"), (kind, line)
    assert lines("option_char", carried, tmp_path)


def unquoted(text: str) -> str:
    return text.replace('"', "")


def test_quotes_go_in_pairs_inside_one_argument(tmp_path: Path) -> None:
    fields = {"Image": REG, "CommandLine": r"reg export HKLM\Software\Run /format:table out /y"}
    made = lines("quote_insert", fields, tmp_path)
    assert made == [
        r'reg e"xpor"t HKLM\Software\Run /f"orma"t:table o"u"t /y',
        r'reg e"x"port HKLM\Software\Run /f"o"rmat:table o"u"t /y',
        r'reg expo"r"t HKLM\Software\Run /form"a"t:table o"u"t /y',
    ]
    for line in made:
        # 따옴표를 떼면 원본과 같고, 레지스트리 키와 너무 짧은 옵션은 그대로다.
        assert unquoted(line) == fields["CommandLine"]
        assert all(token.count('"') in (0, 2) for token in line.split(" "))


def test_quotes_stay_out_of_unlisted_and_risky_places(tmp_path: Path) -> None:
    # 이미 따옴표가 있는 인자, `\\` 뒤, 목록이 허용하지 않은 종류(여기서는 경로)는 건드리지 않는다.
    fields = {"Image": REG, "CommandLine": r'reg add "HKLM\Soft ware" /v C:\Users\a\b.exe'}
    assert lines("quote_insert", fields, tmp_path) == [
        r'reg a"d"d "HKLM\Soft ware" /v C:\Users\a\b.exe'
    ]
    # PowerShell은 자신의 옵션까지만이고, 이 목록에서는 옵션의 값도 허용되지 않았다.
    shell = {"Image": PS, "CommandLine": "powershell -NoProfile -ep bypass -c Get-Process"}
    assert lines("quote_insert", shell, tmp_path)[0] == (
        'powershell -N"oProfil"e -ep bypass -c Get-Process'
    )
    # 와일드카드가 든 인자와, 목록이 경로를 허용하지 않을 때의 파일 이름은 그대로 둔다.
    files = {"Image": REG, "CommandLine": "reg import backup.reg data*"}
    assert lines("quote_insert", files, tmp_path)[0] == 'reg i"mpor"t backup.reg data*'
    # 목록이 옵션을 허용하지 않은 실행 파일에서는 줄표가 둘인 옵션도 그대로 둔다.
    long = {"Image": r"C:\tools\fetcher.exe", "CommandLine": "fetcher --output -k saved"}
    assert lines("quote_insert", long, tmp_path)[0] == 'fetcher --output -k s"ave"d'
    # cmd를 거치는 안쪽 명령에는 따옴표를 더하지 않는다.
    inner = {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd /c reg export KEY out"}
    assert lines("quote_insert", inner, tmp_path) == []


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_candidates_differ_from_the_original_and_repeat_exactly(kind: str, tmp_path: Path) -> None:
    ctx = context(tmp_path, pairs=ORDER)
    first = candidates(kind, REG_ADD, ctx)
    assert first == candidates(kind, REG_ADD, ctx)
    assert len({c.changes for c in first}) == len(first)
    for candidate in first:
        assert any(REG_ADD.get(name) != value for name, value in candidate.changes)
        assert candidate.evidence


def test_variant_log_reads_back_with_only_the_intended_change(tmp_path: Path) -> None:
    records = [
        raw_record(REG, "reg add KEY /f\r\n  & <tail>", 7),
        raw_record(r"C:\Windows\System32\calc.exe", "calc", 8, ParentImage=REG),
    ]
    path = tmp_path / "variant.xml"
    write_checked(path, records, {0: {"CommandLine": "reg add KEY -f"}}, "variant:abc")
    back = list(read_xml(path, ReadReport()))
    original = [normalize(r) for r in records]
    assert [e.record_id for e in back] == [7, 8]
    for before, after in zip(original, back, strict=True):
        changed = {
            k
            for k in set(before.fields) | set(after.fields)
            if before.fields.get(k) != after.fields.get(k)
        }
        assert changed <= {"CommandLine", SYNTHETIC_FIELD}
        assert after.fields[SYNTHETIC_FIELD] == "variant:abc"
    assert back[0].fields["CommandLine"] == "reg add KEY -f"
    assert back[1].fields["CommandLine"] == "calc"


def test_unchanged_copy_keeps_line_breaks_and_markup_characters(tmp_path: Path) -> None:
    record = raw_record(PS, 'powershell & {\r\n  "a<b" > $null\n}', 3)
    path = tmp_path / "copy.xml"
    write_checked(path, [record], {}, None)
    (back,) = read_xml(path, ReadReport())
    assert back.fields == normalize(record).fields


def test_logs_that_would_read_back_differently_are_refused(tmp_path: Path) -> None:
    for bad in (raw_record(REG, "reg \x01"), raw_record(REG, "reg", Extra="")):
        with pytest.raises(NotRepresentable):
            write_checked(tmp_path / "bad.xml", [bad], {}, None)
    with pytest.raises(NotRepresentable):
        write_checked(
            tmp_path / "bad.xml", [raw_record(REG, "reg")], {0: {"NoSuchField": "x"}}, None
        )
    assert not (tmp_path / "bad.xml").exists()
