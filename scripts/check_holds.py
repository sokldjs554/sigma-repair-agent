"""보류가 적절했는지 센다. 보류된 수정안을 채택했다면 채점 로그까지 잡았을지 돌려 본다.

    uv run python scripts/check_holds.py            # 다시 세어 보고서를 쓴다
    uv run python scripts/check_holds.py --check    # 커밋된 보고서와 같은지 본다
    uv run python scripts/check_holds.py --split eval

`JUDGED` 판의 기준으로 돌린 실행을 저장된 응답으로 재생한다. 채점 로그는 끝난 판정을 채점할
때만 쓴다. 판정이나 모델에 주는 글에는 들어가지 않는다.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_copied_values import BENIGN, SIGMA
from run_method import CACHE, RUNS, checks, earlier_answers, make_fixer, plain_rag_answers
from stored_runs import counted_reports

from sigma_repair_agent.evalset.model import DEFAULT_FILES, ROOT, Item, load
from sigma_repair_agent.repair.episode import (
    Bench,
    LoopSolver,
    Solved,
    Solver,
    Workspace,
    prepare,
    run_item,
)
from sigma_repair_agent.sigma.runner import Status, rule_digest
from sigma_repair_agent.verdict import Evidence, Verdict

JUDGED = 4
REPORTS = {"dev": ROOT / "reports" / "holds.json", "eval": ROOT / "reports" / "holds-final.json"}


def causes(evidence: Evidence) -> list[str]:
    """보류로 이끈 측정값. 둘 이상일 수 있다."""
    measured = [b for b in evidence.benign if b.status is Status.OK]
    found = {
        "copied": any(v.copied for v in evidence.added_values),
        "unknown_value": any(v.copied is None for v in evidence.added_values),
        "more_benign_hits": any(b.hits > (b.hits_before or 0) for b in measured),
        "no_benign_measured": not measured,
        "lost_condition": bool(evidence.lost_words),
    }
    return [name for name, true in found.items() if true]


class Watching:
    """다른 풀이를 그대로 돌리면서, 돌려 본 수정안마다 채점 로그까지 잡는지 적는다."""

    def __init__(self, inner: Solver, item: Item, workspace: Workspace) -> None:
        self.name, self._inner = inner.name, inner
        self._workspace = workspace
        self._rounds = {rnd.repair.sha256: (n, rnd) for n, rnd in enumerate(item.rounds)}
        self.rows: list[dict[str, Any]] = []

    def solve(self, bench: Bench) -> Solved:
        solved = self._inner.solve(bench)
        number, rnd = self._rounds[bench.target[1]]
        for attempt in solved.attempts:
            if attempt.decision is None or attempt.decision.verdict is Verdict.REJECT:
                continue
            rule = attempt.proposal.rule
            caught: bool | None = None  # 채점 로그가 없는 회차는 맞고 틀림을 알 수 없다
            if self._workspace.hidden is not None and rnd.scoring:
                result = bench.run(rule, self._workspace.hidden)
                hits = {m.file_sha256 for m in result.matches}
                caught = result.status is Status.OK and all(s.sha256 in hits for s in rnd.scoring)
            held = attempt.decision.verdict is Verdict.HOLD
            self.rows.append(
                {
                    "round": number,
                    "kind": rnd.kind,
                    "rule_sha256": rule_digest(rule),
                    "verdict": attempt.decision.verdict.value,
                    "causes": causes(bench.measure(rule)) if held else [],
                    "catches_scoring_logs": caught,
                    "round_adopted": solved.adopted is not None,
                }
            )
        return solved


def look(job: tuple[str, str]) -> list[dict[str, Any]]:
    name, item_id = job
    report = json.loads((RUNS / name).read_text(encoding="utf-8"))
    split = name.split(".")[-2]
    item = next(i for i in load().split(split) if i.id == item_id)
    llm: dict[str, Any] | None = None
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
        llm["plain"] = str(plain_rag_answers(llm, split, report["criteria"]))
        llm["before"] = earlier_answers(report["method"], llm, split, report["criteria"])
    fixer, _ = make_fixer(report["method"], report["withheld"], llm, item_id)
    workspace = prepare(item, SIGMA, DEFAULT_FILES, CACHE / "holds" / f"{name}.{item_id}")
    solver = fixer if isinstance(fixer, Solver) else LoopSolver(fixer)
    watching = Watching(solver, item, workspace)
    rule = (SIGMA / item.rule).read_text(encoding="utf-8")
    run = run_item(item, rule, watching, workspace, BENIGN, **checks(report["criteria"]))
    for store in (workspace.visible, workspace.hidden):
        if store is not None:
            store.unlink(missing_ok=True)
            folder = store.parent
    folder.rmdir()
    if rule_digest(run.final_rule) != report["items"][item_id]["final_rule_sha256"]:
        raise RuntimeError(f"{name} {item_id}: 커밋된 결과와 다르게 재생됐다")
    return [
        {"run": name.removesuffix(f".{split}.json"), "item": item_id, **r} for r in watching.rows
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="커밋된 보고서와 비교만 한다")
    parser.add_argument("--split", default="dev", choices=sorted(REPORTS))
    args = parser.parse_args()
    target = REPORTS[args.split]
    jobs = []
    for path in counted_reports((JUDGED,), args.split):
        report = json.loads(path.read_text(encoding="utf-8"))
        jobs += [
            (path.name, item_id)
            for item_id, item in report["items"].items()
            if any(a["verdict"] in ("adopt", "hold") for r in item["rounds"] for a in r["attempts"])
        ]
    with Pool(os.cpu_count()) as pool:
        rows = [row for found in pool.imap(look, jobs) for row in found]
    count: Counter[tuple[str, str, str, bool | None]] = Counter()
    for r in rows:
        why = "+".join(r["causes"]) or "-"
        count[(re.split(r"[.-]", r["run"])[0], r["verdict"], why, r["catches_scoring_logs"])] += 1
    for key, number in sorted(count.items(), key=str):
        print(number, *key)
    text = json.dumps(rows, ensure_ascii=False, indent=1) + "\n"
    if args.check:
        same = target.read_text(encoding="utf-8") == text
        print(f"{target.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    target.write_text(text, encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
