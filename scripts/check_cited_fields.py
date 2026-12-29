"""모델이 근거로 든 필드와 실제로 고친 필드가 맞는지, 예외를 더했는지 저장된 실행에서 센다.

    uv run python scripts/check_cited_fields.py            # 다시 세어 보고서를 쓴다
    uv run python scripts/check_cited_fields.py --check    # 커밋된 보고서와 같은지 본다

모델 서버 없이 저장된 응답으로 돈다. 일반 RAG와 에이전트가 낸 수정안 가운데 실제로 돌려 본 것을
모두 본다. 진단 글이 옳은지는 여기서 알 수 없다. 글과 조건이 같은 필드를 말하는지만 센다.
"""

import argparse
import json
import os
import sys
from multiprocessing import Pool
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_copied_values import BENIGN, SIGMA
from run_method import CACHE, RUNS, make_fixer, plain_rag_answers

from sigma_repair_agent.evalset.model import DEFAULT_FILES, ROOT, load
from sigma_repair_agent.repair.copied import _entries
from sigma_repair_agent.repair.episode import Bench, LoopSolver, Solved, Solver, prepare, run_item

REPORT = ROOT / "reports" / "cited-fields.json"
ANSWERS = ROOT / "reports" / "llm"


def entries(rule: str, exclusions: bool) -> set[tuple[str, str]]:
    """탐지 쪽 조건의 값들, 또는 예외로 빼는 묶음(filter)의 값들."""
    found: set[tuple[str, str]] = set()
    for name, body in yaml.safe_load(rule)["detection"].items():
        is_exclusion = str(name).lower().startswith("filter")
        if name not in ("condition", "timeframe") and is_exclusion == exclusions:
            found |= {(key, str(value)) for key, value in _entries(body)}
    return found


class Watching:
    """다른 풀이를 그대로 돌리면서, 돌려 본 수정안마다 근거와 바뀐 곳을 적는다."""

    def __init__(self, inner: Solver) -> None:
        self.name, self._inner = inner.name, inner
        self.rows: list[dict[str, Any]] = []

    def solve(self, bench: Bench) -> Solved:
        solved = self._inner.solve(bench)
        before = bench.case.rule
        for index, attempt in enumerate(solved.attempts):
            if attempt.decision is None:
                continue
            after = attempt.proposal.rule
            changed = {k.split("|")[0] for k, _ in entries(before, False) ^ entries(after, False)}
            cited = {c.field for c in attempt.proposal.citations}
            self.rows.append(
                {
                    "adopted": solved.adopted is not None and index == len(solved.attempts) - 1,
                    "cited_a_changed_field": bool(cited & changed),
                    "cited": sorted(cited),
                    "changed": sorted(changed),
                    "exclusions_added": len(entries(after, True) - entries(before, True)),
                }
            )
        return solved


def look(job: tuple[str, str]) -> list[dict[str, Any]]:
    name, item_id = job
    report = json.loads((RUNS / name).read_text(encoding="utf-8"))
    item = next(i for i in load().split("dev") if i.id == item_id)
    criteria = report.get("criteria", 1)
    # 1판의 실행과 일반 RAG에서 같은 요청을 이미 물었으면 그 답을 쓴다(run_method와 같다).
    first = name.replace("-c2", "").replace(".json", ".jsonl")
    llm: dict[str, Any] = {
        "model": report["model"]["name"],
        "prompt": report["prompt_version"],
        "withheld": report["withheld"],
        "url": None,
        "stored": str(ANSWERS / name.replace(".json", ".jsonl")),
        "sigma": str(SIGMA),
        "attack": str(CACHE / "attack-stix" / "enterprise-attack-20.2.json"),
    }
    llm["plain"] = str(plain_rag_answers(llm, "dev", criteria))
    llm["before"] = [str(plain_rag_answers(llm, "dev")), str(ANSWERS / first)]
    fixer, _ = make_fixer(report["method"], report["withheld"], llm, item_id)
    watching = Watching(fixer if isinstance(fixer, Solver) else LoopSolver(fixer))
    out = CACHE / "cited" / f"{name}.{item_id}"
    workspace = prepare(item, SIGMA, DEFAULT_FILES, out)
    rule = (SIGMA / item.rule).read_text(encoding="utf-8")
    run_item(item, rule, watching, workspace, BENIGN, check_copied=criteria != 1)
    for store in (workspace.visible, workspace.hidden):
        if store is not None:
            store.unlink(missing_ok=True)
    out.rmdir()
    return [{"run": name.removesuffix(".dev.json"), "item": item_id, **r} for r in watching.rows]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="커밋된 보고서와 비교만 한다")
    args = parser.parse_args()
    jobs = []
    for path in sorted(RUNS.glob("*.dev.json")):
        if path.name.startswith(("agent", "plain_rag")):
            items = json.loads(path.read_text(encoding="utf-8"))["items"]
            jobs += [
                (path.name, item_id)
                for item_id, item in items.items()
                if any(rnd["attempts"] for rnd in item["rounds"])
            ]
    with Pool(os.cpu_count()) as pool:
        rows = [row for found in pool.imap(look, jobs) for row in found]
    for label, chosen in (("돌려 본 수정안", rows), ("채택", [r for r in rows if r["adopted"]])):
        print(
            f"{label} {len(chosen)}건: 근거로 든 필드를 하나도 고치지 않은 것"
            f" {sum(not r['cited_a_changed_field'] for r in chosen)}건,"
            f" 예외를 더한 것 {sum(r['exclusions_added'] > 0 for r in chosen)}건"
        )
    odd = [r for r in rows if not r["cited_a_changed_field"] or r["exclusions_added"]]
    counts = {"measured": len(rows), "adopted": sum(r["adopted"] for r in rows), "listed": odd}
    text = json.dumps(counts, ensure_ascii=False, indent=1) + "\n"
    if args.check:
        same = REPORT.read_text(encoding="utf-8") == text
        print(f"{REPORT.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    REPORT.write_text(text, encoding="utf-8")
    print(f"wrote {REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
