import json
from pathlib import Path

from sigma_repair_agent.evalset.model import Evalset, Item, load
from sigma_repair_agent.knowledge.store import (
    Doc,
    Knowledge,
    build_knowledge,
    check_knowledge,
    field_docs,
    note_docs,
    rule_kinds,
    technique_docs,
)
from tests.logs_helper import rule

KINDS = ("rename", "relocate", "option_char", "quote_insert", "arg_path")


def item(item_id: str, split: str, title: str) -> Item:
    return Item(
        id=item_id,
        title=title,
        rule=f"rules/{item_id}.yml",
        rule_sha256="0" * 64,
        sample="s.xml",
        sample_sha256="0" * 64,
        split=split,
        techniques=("T1003",),
        date="2024-01-01",
        recent=False,
        targets=(1,),
        command_sha256="0" * 64,
        rounds=(),
    )


def evalset(tmp_path: Path) -> Evalset:
    items = (
        item("dev-plain", "dev", "Net user add"),
        item("dev-ready", "dev", "Schtasks delete"),
        item("eval-one", "eval", "Secret test rule"),
    )
    bodies = {
        "dev-plain": "  sel:\n    CommandLine|contains: 'net user'\n  condition: sel",
        "dev-ready": (
            "  img:\n    - Image|endswith: '\\schtasks.exe'\n"
            "    - OriginalFileName: 'schtasks.exe'\n"
            "  cli:\n    CommandLine|contains|windash: '/delete'\n  condition: img and cli"
        ),
        "eval-one": "  sel:\n    CommandLine|contains: 'answer-of-the-test'\n  condition: sel",
    }
    (tmp_path / "rules").mkdir()
    for name, body in bodies.items():
        (tmp_path / "rules" / f"{name}.yml").write_text(rule(body), encoding="utf-8")
    return Evalset("t", "seed", {}, KINDS, items, ())


def attack(tmp_path: Path) -> Path:
    def pattern(tid: str, name: str, text: str, **more: object) -> dict[str, object]:
        ref = {"source_name": "mitre-attack", "external_id": tid}
        return {
            "type": "attack-pattern",
            "name": name,
            "description": text,
            "external_references": [ref],
            **more,
        }

    objects = [
        pattern(
            "T1003",
            "OS Credential Dumping",
            "Adversaries dump [credentials](https://x) <code>now</code>.(Citation: A) "
            + "x " * 900,
        ),
        pattern("T1036.003", "Rename Legitimate Utilities", "Adversaries may rename utilities."),
        pattern("T9999", "Old", "gone", revoked=True),
        {"type": "malware", "name": "not a technique"},
    ]
    path = tmp_path / "attack.json"
    path.write_text(json.dumps({"objects": objects}), encoding="utf-8")
    return path


def test_only_practice_rules_are_in_the_material(tmp_path: Path) -> None:
    ev = evalset(tmp_path)
    kn = build_knowledge(ev, tmp_path, attack(tmp_path))
    assert {d.id for d in kn.of("rule")} == {"dev-plain", "dev-ready"}
    assert not any("answer-of-the-test" in d.text for d in kn.docs)
    assert check_knowledge(kn, ev) == []
    # 시험용 룰이 섞이면 검사에 걸린다.
    leaked = Knowledge([*kn.docs, Doc("eval-one", "rule", "Secret test rule", "...")])
    assert len(check_knowledge(leaked, ev)) == 2


def test_technique_text_is_cleaned_and_cut(tmp_path: Path) -> None:
    docs = {d.id: d for d in technique_docs(attack(tmp_path))}
    assert set(docs) == {"T1003", "T1036.003"}
    text = docs["T1003"].text
    assert text.startswith("Adversaries dump credentials now.") and text.endswith("...")
    assert len(text) < 920 and "Citation" not in text
    assert docs["T1036.003"].kinds == {"rename"}


def test_a_withheld_kind_takes_everything_with_its_label(tmp_path: Path) -> None:
    ev = evalset(tmp_path)
    kn = build_knowledge(ev, tmp_path, attack(tmp_path))
    assert {tuple(sorted(d.kinds)) for d in kn.of("note")} == {
        ("rename",),
        ("relocate",),
        ("option_char",),
        ("quote_insert",),
    }
    # 변형에 이미 대비한 사람의 룰과, 그 변형을 설명하는 기법 설명에도 이름표가 붙는다.
    assert kn.get("rule", "dev-ready").kinds == {"rename", "relocate", "option_char"}  # type: ignore[union-attr]
    assert kn.get("rule", "dev-plain").kinds == frozenset()  # type: ignore[union-attr]
    for kind in ("rename", "relocate", "option_char", "quote_insert"):
        hidden = kn.without([kind])
        assert not [d for d in hidden.docs if kind in d.kinds]
        assert len(hidden.of("note")) == 3 and hidden.get("rule", "dev-plain") is not None
    assert kn.without(["rename"]).get("technique", "T1036.003") is None
    assert kn.without(["option_char"]).get("rule", "dev-ready") is None
    assert len(kn.without(["arg_path"]).docs) == len(kn.docs)  # 그 종류의 자료가 없다


def test_search_finds_by_shared_words_and_is_repeatable(tmp_path: Path) -> None:
    kn = build_knowledge(evalset(tmp_path), tmp_path, None)
    assert [d.id for d in kn.search("schtasks /delete /tn x", "rule", 2)] == ["dev-ready"]
    assert kn.search("schtasks delete", "rule", 2, exclude=["dev-ready"]) == []
    assert kn.search("net user", "note", 5) == [] and kn.search("", "rule", 5) == []
    assert kn.search('" OR 1 -- NEAR(', "rule", 5) == []  # 질의의 기호는 낱말이 아니다
    assert kn.search("schtasks net user", "rule", 5) == kn.search("schtasks net user", "rule", 5)


def test_rule_labels_come_from_what_the_rule_shows() -> None:
    assert rule_kinds("Image|endswith: x") == frozenset()
    assert rule_kinds("OriginalFileName: x") == {"rename", "relocate"}
    assert rule_kinds("CommandLine|contains|windash: -x") == {"option_char"}
    assert rule_kinds('CommandLine|re: \'s"*a"*v"*e\'') == {"quote_insert"}


def test_the_shipped_material_fits_the_committed_evalset() -> None:
    ev = load()
    kn = Knowledge([*field_docs(), *note_docs()])
    assert check_knowledge(kn, ev) == []
    assert all(len(d.kinds) == 1 for d in kn.of("note"))
    # 필드 사전은 필드가 무엇인지만 말한다. 어떤 변형에 어떻게 쓰라는 말이 없다.
    words = ("rename", "renamed", "copied", "attacker", "evade", "windash", "quote")
    assert not [d.id for d in kn.of("field") if any(w in d.text.lower() for w in words)]
