import dataclasses
from pathlib import Path

import pytest

from sigma_repair_agent.evalset.build import (
    ROUND_KINDS,
    Source,
    choose,
    command_digest,
    plan_rounds,
    split_sources,
)
from sigma_repair_agent.evalset.leakcheck import check
from sigma_repair_agent.evalset.model import (
    Evalset,
    EvalsetMismatch,
    Instance,
    Item,
    Round,
    digest,
    dumps,
    instance_file,
    load,
    loads,
    verify_files,
)
from sigma_repair_agent.logs.readers import ReadReport, read_xml
from sigma_repair_agent.variants.xmllog import SYNTHETIC_FIELD
from tests.variants_helper import context, raw_record

REG = r"C:\Windows\System32\reg.exe"


def source(
    name: str, techniques: tuple[str, ...], date: str = "2023-05-01", sample: str = ""
) -> Source:
    return Source(
        id=name,
        title=name,
        rule=f"rules/{name}.yml",
        rule_sha256="0" * 64,
        sample=f"samples/{name}.evtx",
        sample_sha256=sample or digest("sample " + name),
        techniques=techniques,
        date=date,
    )


def split(sources: list[Source], commands: dict[str, str] | None = None) -> dict[str, str]:
    return split_sources(sources, commands or {s.id: digest("command " + s.id) for s in sources})


def test_items_sharing_a_technique_stay_together() -> None:
    sources = [
        source("a", ("T1000",)),
        source("b", ("T1000", "T2000")),
        source("c", ("T2000",)),
        source("d", ("T3000",)),
        source("e", ()),
    ]
    sides = split(sources)
    assert sides["a"] == sides["b"] == sides["c"] == "eval"  # 가장 큰 묶음
    assert sides["d"] == sides["e"] == "dev"


def test_items_sharing_a_sample_or_command_stay_together() -> None:
    big = [source(f"big{i}", ("T1000",)) for i in range(3)]
    same_sample = source("s", ("T7000",), sample=big[0].sample_sha256)
    same_command = source("c", ("T8000",))
    alone = source("x", ("T9000",))
    commands = {s.id: digest(s.id) for s in [*big, same_sample, alone]}
    commands["c"] = commands["big1"]
    sides = split_sources([*big, same_sample, same_command, alone], commands)
    assert sides["s"] == sides["c"] == "eval"
    assert sides["x"] == "dev"


def test_recent_rules_are_never_practice_items() -> None:
    sources = [
        source("a", ("T1000",)),
        source("b", ("T1000",)),
        source("new", ("T5000",), date="2026-02-01"),
        source("old-same-technique", ("T5000",)),
        source("d", ("T3000",)),
    ]
    sides = split(sources)
    assert sides["new"] == sides["old-same-technique"] == "eval"
    assert sides["d"] == "dev"


def test_choice_is_fixed_and_keeps_value_pools_apart() -> None:
    options = [f"name=n{i}" for i in range(6)]
    pools = {o: ("repair" if i < 3 else "scoring") for i, o in enumerate(options)}
    picked = choose("sample", "rename", options, pools)
    assert picked == choose("sample", "rename", list(reversed(options)), pools)
    assert pools[picked[0]] == "repair" and all(pools[p] == "scoring" for p in picked[1:])
    assert len(picked) == 3
    plain = choose("sample", "option_char", options, {})
    assert len(plain) == 3 and len(set(plain)) == 3
    assert choose("sample", "rename", options[3:], pools) == []  # 수정용 값이 없으면 만들지 않는다


def test_command_digest_ignores_case_and_spacing() -> None:
    a = [raw_record(REG, "reg  add KEY /f ")]
    b = [raw_record(REG.upper(), "REG add  key /F")]
    assert command_digest(a, [0]) == command_digest(b, [0])
    assert command_digest(a, [0]) != command_digest([raw_record(REG, "reg add KEY")], [0])


def test_planned_rounds_write_marked_logs(tmp_path: Path) -> None:
    records = [raw_record(REG, r"reg add HKLM\K /v name /d C:\Users\u\x.exe /f", 5)]
    ctx = context(tmp_path, pairs={("reg", "add"): [("v", "d"), ("d", "f"), ("v", "f")]})
    out = tmp_path / "files"
    rounds = plan_rounds(source("item", ()), records, [0], ctx, out)
    assert {r.kind for r in rounds} == {
        "rename",
        "relocate",
        "option_char",
        "arg_path",
        "option_order",
        "quote_insert",
    }
    assert rounds == plan_rounds(source("item", ()), records, [0], ctx, tmp_path / "again")
    for rnd in rounds:
        assert rnd.scoring, rnd.kind
        (event,) = read_xml(out / instance_file("item", rnd.kind, "repair"), ReadReport())
        assert event.fields[SYNTHETIC_FIELD].startswith("variant:")
        assert event.record_id == 5


def clean() -> Evalset:
    def rounds(*kinds: str) -> tuple[Round, ...]:
        made = []
        for kind in kinds:
            values = {
                "rename": ("name=hostsvc", "name=sysmgr"),
                "relocate": ("folder=C:\\ProgramData\\", "folder=C:\\Temp\\"),
            }
            repair, scoring = values.get(kind, ("a", "b"))
            made.append(
                Round(
                    kind,
                    Instance(repair, digest(kind + repair + str(len(made)))),
                    (Instance(scoring, digest(kind + scoring)),),
                )
            )
        return tuple(made)

    def item(
        name: str, side: str, technique: str, kinds: tuple[str, ...], recent: bool = False
    ) -> Item:
        made = rounds(*kinds)
        made = tuple(
            dataclasses.replace(
                r,
                repair=Instance(r.repair.param, digest(name + r.kind + "repair")),
                scoring=tuple(
                    Instance(s.param, digest(name + r.kind + "scoring")) for s in r.scoring
                ),
            )
            for r in made
        )
        return Item(
            id=name,
            title=name,
            rule=f"rules/{name}.yml",
            rule_sha256="0" * 64,
            sample=f"samples/{name}.evtx",
            sample_sha256=digest("sample" + name),
            split=side,
            techniques=(technique,),
            date="2026-03-01" if recent else "2022-01-01",
            recent=recent,
            targets=(1,),
            command_sha256=digest("command" + name),
            rounds=made,
        )

    return Evalset(
        version="t",
        seed="t",
        sources={"sigma": "x"},
        kinds=ROUND_KINDS,
        items=(
            item("practice", "dev", "T1000", ("rename", "option_char")),
            item("exam", "eval", "T2000", ("rename", "relocate", "option_order"), recent=True),
        ),
        excluded=(),
    )


def with_item(evalset: Evalset, index: int, **changes: object) -> Evalset:
    items = list(evalset.items)
    items[index] = dataclasses.replace(items[index], **changes)  # type: ignore[arg-type]
    return dataclasses.replace(evalset, items=tuple(items))


def test_clean_set_has_no_leaks() -> None:
    assert check(clean()) == []


def test_planted_leaks_are_caught() -> None:
    base = clean()
    practice, exam = base.items
    planted = {
        "공격 기법": with_item(base, 0, techniques=("T2000",)),
        "샘플 파일": with_item(base, 0, sample_sha256=exam.sample_sha256),
        "명령": with_item(base, 0, command_sha256=exam.command_sha256),
        "2026년 이후": with_item(base, 0, recent=True),
        "목록에 없는 변형 종류": with_item(
            base, 0, rounds=(dataclasses.replace(practice.rounds[0], kind="made_up"),)
        ),
        "같은 변형 종류의 회차가 두 번": with_item(
            base,
            1,
            rounds=(*exam.rounds, dataclasses.replace(exam.rounds[0], scoring=())),
        ),
        "변형 종류 목록": dataclasses.replace(base, kinds=(*base.kinds, "rename")),
        "수정용이면서 채점용": with_item(
            base,
            0,
            rounds=(dataclasses.replace(practice.rounds[0], repair=exam.rounds[0].scoring[0]),),
        ),
        "한 회차 안에 같은 로그": with_item(
            base,
            1,
            rounds=(dataclasses.replace(exam.rounds[0], scoring=(exam.rounds[0].repair,)),),
        ),
        "채점용 값이 채점용 묶음 밖": with_item(
            base,
            1,
            rounds=(
                dataclasses.replace(
                    exam.rounds[0],
                    scoring=(Instance("name=mstools", exam.rounds[0].scoring[0].sha256),),
                ),
            ),
        ),
        "원본과 내용이 같은": with_item(
            base,
            1,
            rounds=(
                dataclasses.replace(
                    exam.rounds[0], repair=Instance("name=hostsvc", exam.sample_sha256)
                ),
            ),
        ),
        "번 나온다": dataclasses.replace(base, items=(practice, exam, exam)),
    }
    for expected, evalset in planted.items():
        problems = check(evalset)
        assert any(expected in p for p in problems), (expected, problems)


def test_manifest_text_round_trips_and_is_pinned(tmp_path: Path) -> None:
    evalset = clean()
    text = dumps(evalset)
    assert loads(text) == evalset
    manifest, lock = tmp_path / "manifest.json", tmp_path / "evalset.sha256"
    manifest.write_text(text, encoding="utf-8")
    lock.write_text(digest(text) + "\n", encoding="utf-8")
    assert load(manifest, lock) == evalset
    # 한 글자라도 바뀌면 읽지 않는다
    manifest.write_text(text.replace("T2000", "T2001"), encoding="utf-8")
    with pytest.raises(EvalsetMismatch):
        load(manifest, lock)


def test_variant_logs_must_match_the_manifest(tmp_path: Path) -> None:
    base = clean()
    rnd = base.items[0].rounds[0]
    path = tmp_path / instance_file("practice", rnd.kind, "repair")
    path.write_text("log", encoding="utf-8")
    pinned = dataclasses.replace(rnd, repair=Instance(rnd.repair.param, digest("log")), scoring=())
    evalset = dataclasses.replace(
        base, items=(dataclasses.replace(base.items[0], rounds=(pinned,)),)
    )
    assert verify_files(evalset, tmp_path) == 1
    path.write_text("tampered", encoding="utf-8")
    with pytest.raises(EvalsetMismatch, match="changed"):
        verify_files(evalset, tmp_path)
    path.unlink()
    with pytest.raises(EvalsetMismatch, match="missing"):
        verify_files(evalset, tmp_path)


def test_committed_evalset_is_pinned_and_leak_free() -> None:
    evalset = load()
    assert check(evalset) == []
    assert {i.split for i in evalset.items} == {"dev", "eval"}
    assert not evalset.excluded
