"""수정 방식 하나를 평가셋의 회차 시나리오에 끝까지 돌린다.

    uv run python scripts/run_method.py --method rule_based --split dev \\
        --benign win7=data/cache/stores/win7.sqlite win10=data/cache/stores/win10.sqlite
    uv run python scripts/run_method.py --method rule_based --withhold quote_insert --split dev ...

`--withhold`에 적은 변형 종류는 그 방식에 알려 주지 않는다(그 종류의 지식을 뺀다).

결과는 `reports/runs/<방식>.<구분>.json`에 쓴다. 고친 룰의 본문은 저장소에 넣지 않고
`data/cache/runs/` 아래에 둔다. 시험용은 `--final`을 붙여야 돈다. 시험용 결과를 본 뒤에
방식을 고치면 그 결과는 더 이상 시험이 아니기 때문이다.
"""

import argparse
import json
import sqlite3
import sys
from multiprocessing import Pool
from pathlib import Path

from baseline import dump

from sigma_repair_agent.evalset.leakcheck import check
from sigma_repair_agent.evalset.model import (
    DEFAULT_FILES,
    DEFAULT_LOCK,
    ROOT,
    Item,
    load,
    verify_files,
)
from sigma_repair_agent.evalset.outcomes import outcomes_of_run
from sigma_repair_agent.evalset.recordings import check_regression
from sigma_repair_agent.logs.store import read_meta
from sigma_repair_agent.repair.episode import ItemRun, prepare, run_item
from sigma_repair_agent.repair.proposal import Fixer
from sigma_repair_agent.repair.rule_based import RuleBasedFixer
from sigma_repair_agent.scoring import score
from sigma_repair_agent.sigma.runner import ENGINE_VERSION, rule_digest, run_rule

RUNS = ROOT / "reports" / "runs"
RECORDINGS_REPORT = ROOT / "reports" / "baseline-recordings.json"
BENIGN_REPORT = ROOT / "reports" / "baseline-benign.json"
CACHE = ROOT / "data" / "cache"


def make_fixer(method: str, withheld: list[str]) -> Fixer:
    if method == "rule_based":
        return RuleBasedFixer(withheld)
    raise SystemExit(f"unknown method: {method}")


def _attempt(attempt) -> dict:  # type: ignore[no-untyped-def]
    decision = attempt.decision
    return {
        "steps": [step.recipe for step in attempt.proposal.steps],
        "rule_sha256": rule_digest(attempt.proposal.rule),
        "problems": list(attempt.problems),
        "verdict": decision.verdict.value if decision else None,
        "reason": decision.reasons[0] if decision and decision.reasons else None,
    }


def _record(run: ItemRun, recordings: list | None) -> dict:
    return {
        "benign_hits_before": run.outcome.benign_hits_before,
        "final_rule_sha256": rule_digest(run.final_rule),
        "recordings": recordings,
        "rounds": [
            {
                "kind": t.outcome.kind,
                "first_hit": t.outcome.first_hit,
                "adopted": t.outcome.adopted,
                "scoring_hits": list(t.outcome.scoring_hits),
                "earlier_total": t.outcome.earlier_total,
                "earlier_lost": t.outcome.earlier_lost,
                "benign_hits": t.outcome.benign_hits,
                "attempts": [_attempt(a) for a in t.attempts],
            }
            for t in run.rounds
        ],
    }


def _work(job: tuple) -> tuple[str, dict]:
    item, method, withheld, sigma, files, benign, rec_store, rec_rows, out = job
    base_rule = (Path(sigma) / item.rule).read_text(encoding="utf-8")
    workspace = prepare(item, Path(sigma), Path(files), Path(out) / "stores")
    run = run_item(item, base_rule, make_fixer(method, withheld), workspace, benign)
    for store in (workspace.visible, workspace.hidden):
        if store is not None:
            store.unlink(missing_ok=True)
    recordings = None
    if rec_store is not None:
        if run.final_rule == base_rule:
            kept = [(row["closeness"], row["events"], 0) for row in rec_rows]
        else:
            original = run_rule(base_rule, Path(rec_store), timeout_s=300)
            repaired = run_rule(run.final_rule, Path(rec_store), timeout_s=300)
            kept = [
                (k.closeness, k.events, k.lost)
                for k in check_regression(rec_rows, original, repaired)
            ]
        recordings = [{"closeness": c, "events": e, "lost": n} for c, e, n in kept]
    if run.final_rule != base_rule:
        rules = Path(out) / "rules"
        rules.mkdir(parents=True, exist_ok=True)
        (rules / f"{item.id}.yml").write_text(run.final_rule, encoding="utf-8")
    return item.id, _record(run, recordings)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--method", required=True, choices=["rule_based"])
    parser.add_argument("--withhold", nargs="*", default=[], metavar="변형종류")
    parser.add_argument("--split", required=True, choices=["dev", "eval"])
    parser.add_argument("--final", action="store_true", help="시험용을 돌린다")
    parser.add_argument("--benign", nargs="+", required=True, metavar="이름=저장소.sqlite")
    parser.add_argument("--recordings", type=Path, help="녹화의 프로세스 생성 이벤트 저장소")
    parser.add_argument("--sigma", type=Path, default=CACHE / "sigma")
    parser.add_argument("--files", type=Path, default=DEFAULT_FILES)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--check", action="store_true", help="커밋된 결과와 다르면 실패한다")
    args = parser.parse_args()
    if args.split == "eval" and not args.final:
        print("시험용은 --final을 붙여야 돈다", file=sys.stderr)
        return 2

    evalset = load()
    verify_files(evalset, args.files)
    problems = check(evalset)
    unknown = sorted(set(args.withhold) - set(evalset.kinds))
    if problems or unknown:
        print("\n".join([*problems, *(f"모르는 변형 종류: {k}" for k in unknown)]), file=sys.stderr)
        return 1
    fixer = make_fixer(args.method, args.withhold)
    benign = {n: Path(p) for n, p in (pair.split("=", 1) for pair in args.benign)}
    # 사람이 쓴 룰의 기준 결과를 잴 때와 같은 정상 로그여야 견줄 수 있다.
    known = json.loads(BENIGN_REPORT.read_text(encoding="utf-8"))["sets"]
    benign_sets = {}
    for set_name, store in benign.items():
        with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
            benign_sets[set_name] = read_meta(db)["logset_sha256"]
    if benign_sets != {n: v["logset_sha256"] for n, v in known.items()}:
        print("정상 로그가 기준 결과를 잴 때의 것과 다르다", file=sys.stderr)
        return 1
    rec_rows: dict[str, list] = {}
    if args.recordings:
        report = json.loads(RECORDINGS_REPORT.read_text(encoding="utf-8"))
        if report["evalset_sha256"] != DEFAULT_LOCK.read_text(encoding="utf-8").split()[0]:
            print("녹화 보고서가 다른 평가셋으로 만들어졌다", file=sys.stderr)
            return 1
        rec_rows = report["items"]

    name = f"{fixer.name}.{args.split}"
    out = CACHE / "runs" / name
    items: tuple[Item, ...] = evalset.split(args.split)
    jobs = [
        (
            item,
            args.method,
            args.withhold,
            str(args.sigma),
            str(args.files),
            benign,
            str(args.recordings) if args.recordings else None,
            rec_rows.get(item.id, []),
            str(out),
        )
        for item in items
    ]
    with Pool(args.jobs) as pool:
        results = dict(pool.imap_unordered(_work, jobs, chunksize=1))

    report = {
        "method": args.method,
        "withheld": sorted(args.withhold),
        "split": args.split,
        "evalset_sha256": DEFAULT_LOCK.read_text(encoding="utf-8").split()[0],
        "sigma_commit": evalset.sources["sigma"],
        "engine_version": ENGINE_VERSION,
        "benign_sets": benign_sets,
        "recordings_measured": bool(args.recordings),
        "items": results,
    }
    text = dump(report)
    target = RUNS / f"{name}.json"
    if args.check:
        same = target.exists() and target.read_text(encoding="utf-8") == text
        print(f"{target.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    RUNS.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    card = score(outcomes_of_run(report))
    print(f"wrote {target}")
    print(f"수정 전 탐지율 {card.first_detection}")
    print(f"수정 후 탐지율 {card.after_fix_detection}")
    print(f"회귀 {card.regression}  늘어난 오탐 {card.benign_added}")
    for note in card.notes:
        print(f"  {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
