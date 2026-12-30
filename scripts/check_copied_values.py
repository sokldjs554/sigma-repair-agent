"""채택된 수정이 놓친 이벤트의 값을 옮겨 적은 것인지 저장된 실행 전부에서 세어 본다.

    uv run python scripts/check_copied_values.py            # 다시 세어 보고서와 문서를 쓴다
    uv run python scripts/check_copied_values.py --check    # 커밋된 보고서와 같은지 본다

모델 서버 없이 저장된 응답으로 돈다. 채택된 수정마다 두 가지를 견준다.
- 옮겨 적은 값이 있는가(`repair/copied.py`). 채점용 로그를 쓰지 않는다. 그대로 옮긴 것(기준 2판)과,
  본 자리에만 차이를 허용한 정규식(3판에서 더한 것)을 나눠 센다.
- 숨겨 둔 채점용 로그를 전부 잡았는가. 이것은 검사가 맞았는지 볼 때만 쓴다.

이미 끝난 실행에 검사를 대 본 것이다. 검사를 켜고 다시 돌리면 보류된 뒤에 모델이 다른 답을 낼 수
있으므로, 그때의 채택 수는 여기서 알 수 없다.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_method import CACHE, RUNS, make_fixer, plain_rag_answers
from stored_runs import counted_reports

from sigma_repair_agent.evalset.model import DEFAULT_FILES, ROOT, load
from sigma_repair_agent.repair.episode import Bench, LoopSolver, Solved, Solver, prepare, run_item
from sigma_repair_agent.sigma.runner import rule_digest
from sigma_repair_agent.verdict import ValueCheck

REPORT = ROOT / "reports" / "copied-values.json"
SIGMA = CACHE / "sigma"
BENIGN = {name: CACHE / "stores" / f"{name}.sqlite" for name in ("win7", "win10")}


class Watching:
    """다른 풀이를 그대로 돌리면서, 채택된 수정에 검사를 대 본다."""

    def __init__(self, inner: Solver) -> None:
        self.name, self._inner = inner.name, inner
        self.found: dict[str, tuple[ValueCheck, ...]] = {}  # 놓친 로그의 해시 → 새로 더한 값

    def solve(self, bench: Bench) -> Solved:
        solved = self._inner.solve(bench)
        if solved.adopted is not None:
            self.found[bench.target[1]] = bench.added(solved.adopted.rule, check_options=True)
        return solved


def look(job: tuple[str, str]) -> list[dict]:  # type: ignore[type-arg]
    name, item_id = job
    report = json.loads((RUNS / name).read_text(encoding="utf-8"))
    item = next(i for i in load().split("dev") if i.id == item_id)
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
    watching = Watching(fixer if isinstance(fixer, Solver) else LoopSolver(fixer))
    out = CACHE / "copied" / f"{name}.{item_id}"
    workspace = prepare(item, SIGMA, DEFAULT_FILES, out)
    rule = (SIGMA / item.rule).read_text(encoding="utf-8")
    run = run_item(item, rule, watching, workspace, BENIGN)
    for store in (workspace.visible, workspace.hidden):
        if store is not None:
            store.unlink(missing_ok=True)
    out.rmdir()
    if rule_digest(run.final_rule) != report["items"][item_id]["final_rule_sha256"]:
        raise RuntimeError(f"{name} {item_id}: 커밋된 결과와 다르게 재생됐다")
    rows = []
    for number, (rnd, trace) in enumerate(zip(item.rounds, run.rounds, strict=True)):
        if not trace.outcome.adopted:
            continue
        added = watching.found[rnd.repair.sha256]
        hits = trace.outcome.scoring_hits
        rows.append(
            {
                "run": name.removesuffix(".dev.json"),
                "item": item_id,
                "round": number,
                "kind": rnd.kind,
                "good": bool(hits) and all(hits),
                "copied": sum(a.copied is True and not a.seen_places_only for a in added),
                "seen_places_only": sum(a.seen_places_only for a in added),
                "added": len(added),
                "not_measured": sum(a.copied is None for a in added),
            }
        )
    return rows


def family(run: str) -> str:
    return re.split(r"[.-]", run)[0]


def table(rows: list[dict], with_options: bool) -> list[str]:  # type: ignore[type-arg]
    count = Counter(
        (
            family(r["run"]),
            r["good"],
            r["copied"] > 0 or (with_options and r["seen_places_only"] > 0),
        )
        for r in rows
    )
    lines = [
        "| 방식 | 채점 로그를 놓친 채택: 검사가 거름 | 채점 로그까지 잡은 채택: 검사가 잘못 막음 |",
        "|---|---|---|",
    ]
    names = sorted({family(r["run"]) for r in rows})
    model = [n for n in names if n != "rule_based"]
    for label, group in [*((n, [n]) for n in names), ("모델을 쓴 실행 전부", model)]:
        bad = [sum(count[n, False, held] for n in group) for held in (True, False)]
        good = [sum(count[n, True, held] for n in group) for held in (True, False)]
        lines.append(f"| {label} | {bad[0]}/{sum(bad)} | {good[0]}/{sum(good)} |")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="커밋된 보고서와 비교만 한다")
    args = parser.parse_args()
    jobs = []
    for path in counted_reports():
        report = json.loads(path.read_text(encoding="utf-8"))
        if report.get("criteria", 1) != 1:
            continue  # 이 검사를 이미 켜고 돌린 실행이다
        jobs += [
            (path.name, item_id)
            for item_id, item in report["items"].items()
            if any(rnd["adopted"] for rnd in item["rounds"])
        ]
    with Pool(os.cpu_count()) as pool:
        rows = [row for found in pool.imap(look, jobs) for row in found]
    for title, with_options in (("기준 2판의 검사", False), ("기준 3판의 검사", True)):
        print("\n".join([title, "", *table(rows, with_options), ""]))
    text = json.dumps(rows, ensure_ascii=False, indent=1) + "\n"
    if args.check:
        same = REPORT.read_text(encoding="utf-8") == text
        print(f"{REPORT.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    REPORT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
