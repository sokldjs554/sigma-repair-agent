"""정상 로그에서 룰이 걸린 사례를 뽑아, 사용자 과제 U3의 검토 자료를 만든다.

    uv run python scripts/build_benign_cases.py            # docs/tasks/U3-cases.md를 쓴다
    uv run python scripts/build_benign_cases.py --check    # 커밋된 자료와 같은지 본다

어떤 룰이 걸렸는지의 목록은 본 뒤에 고르는 규칙을 정했다. 규칙이 고른 사례는 빼거나 바꾸지 않는다.

- 사람이 쓴 룰: SigmaHQ의 프로세스 생성 룰 전부를 정상 로그 두 묶음에 돌려, (룰, 로그 묶음)마다
  걸린 이벤트 하나.
- 수정안: 저장된 연습용 실행에서 정상 로그에 새로 걸린 수정안들. 문항마다 가장 여러 번 나온
  룰 하나를 골라, (룰, 로그 묶음)마다 새로 걸린 이벤트 하나.

어느 이벤트를 고를지는 룰, 로그 파일, 기록 번호를 이은 글의 해시가 가장 작은 것으로 정한다.
"""

import argparse
import difflib
import hashlib
import json
import os
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterator
from multiprocessing import Pool
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_copied_values import BENIGN, SIGMA
from run_method import CACHE, RUNS, make_fixer, plain_rag_answers
from stored_runs import counted_reports

from sigma_repair_agent.evalset.model import DEFAULT_FILES, ROOT, load
from sigma_repair_agent.repair.episode import Bench, LoopSolver, Solved, Solver, prepare, run_item
from sigma_repair_agent.sigma.runner import Status, rule_digest, run_rule

DOC = ROOT / "docs" / "tasks" / "U3-cases.md"
RULES = SIGMA / "rules" / "windows" / "process_creation"
FIELDS = (
    "UtcTime",
    "Image",
    "OriginalFileName",
    "Description",
    "Company",
    "CommandLine",
    "CurrentDirectory",
    "User",
    "IntegrityLevel",
    "ParentImage",
    "ParentCommandLine",
)
NAMES_4688 = {"NewProcessName": "Image", "ParentProcessName": "ParentImage"}
Event = tuple[str, int]


def hits(rule: str, name: str) -> set[Event]:
    result = run_rule(rule, BENIGN[name], timeout_s=300)
    if result.status is not Status.OK:
        return set()
    return {(m.file_sha256, m.record_id) for m in result.matches}


def human(path: str) -> list[tuple[str, str, set[Event]]]:
    rule = Path(path).read_text(encoding="utf-8")
    return [(path, name, found) for name in BENIGN if (found := hits(rule, name))]


def noisy_repairs() -> list[tuple[str, str, str]]:
    """정상 로그에 새로 걸린 수정안. 문항마다 (실행, 문항, 룰의 해시) 하나."""
    seen: dict[str, Counter[str]] = {}
    where: dict[tuple[str, str], str] = {}
    for path in counted_reports():
        report = json.loads(path.read_text(encoding="utf-8"))
        for item_id, item in report["items"].items():
            for attempt in (a for rnd in item["rounds"] for a in rnd["attempts"]):
                reasons = attempt.get("reasons") or [attempt["reason"] or ""]
                if any(r.startswith("정상 로그") and "늘어난" in r for r in reasons):
                    digest = attempt["rule_sha256"]
                    seen.setdefault(item_id, Counter())[digest] += 1
                    where.setdefault((item_id, digest), path.name)
    chosen = []
    for item_id, count in sorted(seen.items()):
        digest = min(count, key=lambda d: (-count[d], d))
        chosen.append((where[item_id, digest], item_id, digest))
    return chosen


class Keeping:
    """다른 풀이를 그대로 돌리면서 나온 룰의 본문을 남긴다."""

    def __init__(self, inner: Solver) -> None:
        self.name, self._inner = inner.name, inner
        self.rules: dict[str, str] = {}

    def solve(self, bench: Bench) -> Solved:
        solved = self._inner.solve(bench)
        self.rules |= {rule_digest(a.proposal.rule): a.proposal.rule for a in solved.attempts}
        return solved


def repaired(job: tuple[str, str, str]) -> list[tuple[str, str, str, set[Event]]]:
    """저장된 응답으로 그 문항을 재생해 룰의 본문을 얻고, 원래 룰보다 새로 걸린 이벤트를 찾는다."""
    name, item_id, digest = job
    report = json.loads((RUNS / name).read_text(encoding="utf-8"))
    item = next(i for i in load().split("dev") if i.id == item_id)
    criteria = report.get("criteria", 1)
    llm = None
    if "model" in report:
        llm = {
            "model": report["model"]["name"],
            "prompt": report["prompt_version"],
            "withheld": report["withheld"],
            "url": None,
            "stored": str(ROOT / "reports" / "llm" / name.replace(".json", ".jsonl")),
            "sigma": str(SIGMA),
            "attack": str(CACHE / "attack-stix" / "enterprise-attack-20.2.json"),
        }
        llm["plain"] = str(plain_rag_answers(llm, "dev"))
    fixer, _ = make_fixer(report["method"], report["withheld"], llm, item_id)
    keeping = Keeping(fixer if isinstance(fixer, Solver) else LoopSolver(fixer))
    out = CACHE / "benign-cases" / item_id
    workspace = prepare(item, SIGMA, DEFAULT_FILES, out)
    base = (SIGMA / item.rule).read_text(encoding="utf-8")
    run_item(item, base, keeping, workspace, BENIGN, check_copied=criteria != 1)
    for store in (workspace.visible, workspace.hidden):
        if store is not None:
            store.unlink(missing_ok=True)
    out.rmdir()
    rule = keeping.rules[digest]
    found = [(item.rule, rule, n, hits(rule, n) - hits(base, n)) for n in BENIGN]
    return [row for row in found if row[3]]


def pick(rule: str, events: set[Event]) -> Event:
    def key(event: Event) -> str:
        return hashlib.sha256(f"{rule_digest(rule)}|{event[0]}|{event[1]}".encode()).hexdigest()

    return min(events, key=key)


def read(db: sqlite3.Connection, where: str, values: tuple[Any, ...]) -> Iterator[dict[str, Any]]:
    query = (
        "SELECT f.name, e.record_id, e.channel, e.event_id, e.data FROM event e "
        f"JOIN source_file f ON f.id = e.file_id WHERE {where} ORDER BY e.id"
    )
    for file, record, channel, event_id, data in db.execute(query, values):
        fields = {NAMES_4688.get(k, k): v for k, v in json.loads(data).items()}
        yield {"file": file, "record": record, "log": f"{channel} {event_id}", **fields}


def tree(db: sqlite3.Connection, event: dict[str, Any]) -> list[str]:
    """부모를 셋까지, 자식을 다섯까지. 로그에 기록이 남은 것만 보인다."""
    guid = "e.channel LIKE 'Microsoft-Windows-Sysmon%' AND e.event_id = 1 AND json_extract"
    lines, parent = [], event.get("ParentProcessGuid")
    for step in range(1, 4):
        above = next(read(db, f"{guid}(e.data, '$.ProcessGuid') = ?", (parent,)), None)
        if above is None:
            break
        lines.append(f"- {step}단계 위: `{clean(above.get('CommandLine') or above.get('Image'))}`")
        parent = above.get("ParentProcessGuid")
    below = []
    if event.get("ProcessGuid"):
        below = list(
            read(db, f"{guid}(e.data, '$.ParentProcessGuid') = ?", (event["ProcessGuid"],))
        )
    lines += [f"- 자식: `{clean(c.get('CommandLine') or c.get('Image'))}`" for c in below[:5]]
    if len(below) > 5:
        lines.append(f"- 자식이 {len(below) - 5}개 더 있다")
    return lines or ["- 이 로그에는 앞뒤 프로세스의 기록이 없다"]


def clean(value: Any) -> str:
    text = " ".join(str(value).split()).replace("`", "'")
    return text if len(text) <= 600 else text[:600] + "…"


def dumped(meta: dict[str, Any]) -> list[str]:
    text = yaml.safe_dump(meta["detection"], sort_keys=False, allow_unicode=True, width=1000)
    return text.rstrip().splitlines()


def case(number: int, source: str, path: str, rule: str, name: str, events: set[Event]) -> str:
    sha, record = pick(rule, events)
    meta = yaml.safe_load(rule)
    with sqlite3.connect(f"file:{BENIGN[name]}?mode=ro", uri=True) as db:
        event = next(read(db, "f.sha256 = ? AND e.record_id = ?", (sha, record)))
        around = tree(db, event)
    shown = [f"| {f} | `{clean(event[f])}` |" for f in FIELDS if event.get(f)]
    missing = [f for f in ("CommandLine", "ParentImage") if not event.get(f)]
    if missing:
        shown.append(f"| (기록에 없음) | {', '.join(missing)} |")
    commit = load().sources["sigma"]
    block = ["```yaml", *dumped(meta), "```"]
    if source != HUMAN:
        original = dumped(yaml.safe_load((SIGMA / path).read_text(encoding="utf-8")))
        changes = list(difflib.unified_diff(original, dumped(meta), n=3, lineterm=""))[2:]
        block = ["원래 룰에서 바뀐 곳(`-`가 원래, `+`가 고친 것):", "", "```diff", *changes, "```"]
    link = f"https://github.com/SigmaHQ/sigma/blob/{commit}/{path}"
    return "\n".join(
        [
            f"## 사례 {number}. {meta['title']}",
            "",
            f"{source} · 등급 {meta.get('level', '없음')} · 정상 로그 `{name}`에서 이 룰이"
            f" {'새로 ' if source != HUMAN else ''}걸린 것 {len(events)}건 가운데 하나",
            "",
            f"룰: [{meta['id']}]({link}) (작성자 {clean(meta.get('author', '없음'))}, DRL 1.1)"
            + ("" if source == HUMAN else ". 모델이나 규칙이 고친 룰이다"),
            "",
            f"룰의 설명: {clean(meta.get('description', '없음'))}",
            "",
            *block,
            "",
            f"걸린 이벤트: `{event['file']}`의 {record}번 ({event['log']})",
            "",
            "| 필드 | 값 |",
            "|---|---|",
            *(line.replace("\\|", "|") for line in shown),
            "",
            "앞뒤 프로세스:",
            "",
            *around,
            "",
        ]
    )


HUMAN, REPAIR = "사람이 쓴 룰", "수정안"


def build() -> str:
    paths = [str(p) for p in sorted(RULES.rglob("*.yml"))]
    with Pool(os.cpu_count()) as pool:
        first = pool.map_async(human, paths, chunksize=8)
        second = pool.map_async(repaired, noisy_repairs(), chunksize=1)
        found = [
            (HUMAN, str(Path(p).relative_to(SIGMA)), Path(p).read_text(encoding="utf-8"), n, e)
            for group in first.get()
            for p, n, e in group
        ]
        found += [(REPAIR, *row) for group in second.get() for row in group]
    counts = [
        f"| {i} | {yaml.safe_load(rule)['title']} | {name} | {len(events)} |"
        for i, (source, _, rule, name, events) in enumerate(found, start=1)
        if source == REPAIR
    ]
    cases = [case(i, *row) for i, row in enumerate(found, start=1)]
    head = f"""# U3 검토 자료: 정상 로그에서 걸린 사례 {len(cases)}건

`scripts/build_benign_cases.py`가 만든 것이다. 손으로 고치지 않는다. 고른 규칙은 그 스크립트의
설명에 있다. 판단은 [`U3-answers.yml`](U3-answers.yml)에 적는다.
과제 설명은 [`U3.md`](U3.md)에 있다.

로그는 SigmaHQ가 공개한 정상 로그(Windows 7, Windows 10)다. 룰의 조건은 SigmaHQ의 것이거나
그것을 고친 것이고, 작성자와 원본 주소를 사례마다 적었다.

수정안이 정상 로그에 새로 걸린 건수:

| 사례 | 룰 | 정상 로그 | 새로 걸린 건수 |
|---|---|---|---|
{chr(10).join(counts)}
"""
    return "\n".join([head, *cases])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="커밋된 자료와 비교만 한다")
    args = parser.parse_args()
    text = build()
    if args.check:
        same = DOC.read_text(encoding="utf-8") == text
        print(f"{DOC.name}: {'같다' if same else '커밋된 자료와 다르다'}")
        return 0 if same else 1
    DOC.write_text(text, encoding="utf-8")
    print(f"wrote {DOC}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
