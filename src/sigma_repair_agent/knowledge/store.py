"""찾아볼 자료를 모으고 검색한다.

자료는 네 가지다. 공격 기법 설명(MITRE ATT&CK), 로그 필드 사전, 연습용 문항의 룰, 변형
종류별 수정 노트. 시험용 문항의 룰은 넣지 않는다. 시험용 룰은 고치는 대상이고, 그것을
자료로 주면 답을 보여 주는 셈이 된다.

변형 종류의 이름표가 붙은 자료는 `without()`으로 통째로 뺄 수 있다. 어떤 종류를 "알려 주지
않는" 실행은 그렇게 뺀 자료만 쓴다. 이름표는 수정 노트에만 붙는 것이 아니다. 그 변형에
이미 대비한 연습용 룰과, 그 변형을 그대로 설명하는 기법 설명에도 붙는다.

검색은 SQLite의 전문 검색(FTS5)이다. 자료가 수백 건이고, 필드 이름이나 프로그램 이름처럼
글자가 그대로 맞아야 하는 검색이 대부분이다. 실행할 때마다 고정된 자료에서 다시 만든다.
"""

import json
import re
import sqlite3
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from sigma_repair_agent.evalset.model import Evalset

SOURCES = ("technique", "field", "rule", "note")
TECHNIQUE_CHARS = 900  # 기법 설명은 앞부분만 쓴다


@dataclass(frozen=True)
class Doc:
    id: str
    source: str  # SOURCES 가운데 하나
    title: str
    text: str
    kinds: frozenset[str] = frozenset()  # 변형 종류의 이름표. 그 종류를 숨길 때 빠진다


def _package_yaml(name: str) -> Any:
    text = resources.files("sigma_repair_agent.knowledge").joinpath(name).read_text("utf-8")
    return yaml.safe_load(text)


def field_docs() -> list[Doc]:
    return [
        Doc(f"field-{name}", "field", name, text)
        for name, text in _package_yaml("fields.yml")["fields"].items()
    ]


def note_docs() -> list[Doc]:
    return [
        Doc(n["id"], "note", n["title"], n["text"], kinds=frozenset({n["kind"]}))
        for n in _package_yaml("notes.yml")["notes"]
    ]


def _plain(markdown: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", markdown)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?code>", "", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def technique_docs(attack_json: Path) -> list[Doc]:
    """ATT&CK 묶음에서 기법 번호, 이름, 설명의 앞부분을 뽑는다."""
    labels = _package_yaml("notes.yml")["technique_kinds"]
    docs = []
    for obj in json.loads(attack_json.read_text(encoding="utf-8"))["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked"):
            continue
        ids = [
            ref["external_id"]
            for ref in obj.get("external_references", [])
            if ref.get("source_name") == "mitre-attack" and "external_id" in ref
        ]
        if not ids:
            continue
        text = _plain(obj.get("description", ""))
        if len(text) > TECHNIQUE_CHARS:
            text = text[:TECHNIQUE_CHARS].rsplit(" ", 1)[0] + " ..."
        kinds = frozenset(labels.get(ids[0], []))
        docs.append(Doc(ids[0], "technique", obj["name"], text, kinds))
    return sorted(docs, key=lambda d: d.id)


def rule_kinds(text: str) -> frozenset[str]:
    """룰의 글자에 어떤 변형의 수정 방법이 그대로 보이는지 본다.

    사람이 쓴 룰 가운데에는 이미 변형에 대비한 것이 있다. 그런 룰을 예시로 주면 그 변형을
    알려 주는 셈이므로, 그 종류의 이름표를 붙여 숨길 때 함께 뺀다.
    """
    kinds = set()
    if "OriginalFileName" in text:
        kinds |= {"rename", "relocate"}
    if "windash" in text:
        kinds.add("option_char")
    if re.search(r'"[*?]', text):
        kinds.add("quote_insert")
    return frozenset(kinds)


def rule_docs(evalset: Evalset, sigma: Path) -> list[Doc]:
    """연습용 문항의 룰만 넣는다."""
    docs = []
    for item in evalset.split("dev"):
        rule = yaml.safe_load((sigma / item.rule).read_text(encoding="utf-8"))
        shown = {k: rule[k] for k in ("title", "description", "detection") if k in rule}
        text = yaml.safe_dump(shown, sort_keys=False, allow_unicode=True, width=1000)
        docs.append(Doc(item.id, "rule", item.title, text, rule_kinds(text)))
    return docs


def _terms(query: str) -> list[str]:
    seen: dict[str, None] = {}
    for token in re.findall(r"[A-Za-z0-9_]{3,}", query):
        seen.setdefault(token.lower(), None)
    return list(seen)[:40]


class Knowledge:
    def __init__(self, docs: Iterable[Doc]) -> None:
        self.docs: tuple[Doc, ...] = tuple(docs)
        ids = [(d.source, d.id) for d in self.docs]
        if len(set(ids)) != len(ids):
            raise ValueError("자료의 id가 겹친다")
        self._by_id = {(d.source, d.id): d for d in self.docs}
        self._db = sqlite3.connect(":memory:")
        self._db.execute(
            "create virtual table docs using fts5(id unindexed, source unindexed, title, text)"
        )
        self._db.executemany(
            "insert into docs values (?, ?, ?, ?)",
            [(d.id, d.source, d.title, d.text) for d in self.docs],
        )

    def without(self, kinds: Iterable[str]) -> "Knowledge":
        """그 변형 종류의 이름표가 붙은 자료를 뺀 자료 묶음."""
        hidden = set(kinds)
        return Knowledge(d for d in self.docs if not (d.kinds & hidden))

    def get(self, source: str, doc_id: str) -> Doc | None:
        return self._by_id.get((source, doc_id))

    def of(self, source: str) -> list[Doc]:
        return [d for d in self.docs if d.source == source]

    def search(self, query: str, source: str, k: int, exclude: Sequence[str] = ()) -> list[Doc]:
        """`source` 안에서 질의의 낱말이 많이 겹치는 자료를 `k`개까지 찾는다."""
        terms = _terms(query)
        if not terms or k <= 0:
            return []
        match = " OR ".join(f'"{t}"' for t in terms)
        rows = self._db.execute(
            "select id from docs where docs match ? and source = ? order by bm25(docs), id",
            (match, source),
        ).fetchall()
        found = [self._by_id[(source, row[0])] for row in rows if row[0] not in set(exclude)]
        return found[:k]


def build_knowledge(evalset: Evalset, sigma: Path, attack_json: Path | None) -> Knowledge:
    docs = [*field_docs(), *note_docs(), *rule_docs(evalset, sigma)]
    if attack_json is not None:
        docs += technique_docs(attack_json)
    return Knowledge(docs)


def check_knowledge(knowledge: Knowledge, evalset: Evalset) -> list[str]:
    """자료에 있으면 안 되는 것을 찾는다. 없으면 빈 목록이다."""
    problems = []
    dev = {item.id for item in evalset.split("dev")}
    titles = {item.title for item in evalset.items if item.split != "dev"}
    for doc in knowledge.docs:
        if doc.source not in SOURCES:
            problems.append(f"모르는 자료 종류: {doc.source}")
        if doc.source == "rule" and doc.id not in dev:
            problems.append(f"연습용이 아닌 룰이 자료에 있다: {doc.id}")
        if doc.source == "rule" and doc.title in titles:
            problems.append(f"시험용 룰과 제목이 같은 룰이 자료에 있다: {doc.title}")
        if doc.source == "note" and not doc.kinds:
            problems.append(f"노트에 변형 종류의 이름표가 없다: {doc.id}")
        for kind in sorted(doc.kinds - set(evalset.kinds)):
            problems.append(f"모르는 변형 종류의 이름표: {doc.id} ({kind})")
    return problems
