"""수정 방식 하나를 평가셋의 회차 시나리오에 끝까지 돌린다.

    uv run python scripts/run_method.py --method rule_based --split dev \\
        --benign win7=data/cache/stores/win7.sqlite win10=data/cache/stores/win10.sqlite
    uv run python scripts/run_method.py --method rule_based --withhold quote_insert --split dev ...
    uv run python scripts/run_method.py --method plain_rag --model qwen3-14b \\
        --llm-url http://127.0.0.1:11434/v1 --split dev ...

`--withhold`에 적은 변형 종류는 그 방식에 알려 주지 않는다(그 종류의 지식을 뺀다).

LLM을 쓰는 방식은 `--llm-url`을 주면 그 서버에 묻고 응답을 `reports/llm/`에 저장한다. 주지
않으면 저장된 응답만으로 재생한다. 저장된 응답이 없는 요청이 나오면 멈춘다. API 열쇠가
필요한 서버는 환경 변수 `SIGMA_REPAIR_LLM_API_KEY`로 준다.

결과는 `reports/runs/<방식>.<구분>.json`에 쓴다. 고친 룰의 본문은 저장소에 넣지 않고
`data/cache/runs/` 아래에 둔다. 시험용은 `--final`을 붙여야 돈다. 시험용 결과를 본 뒤에
방식을 고치면 그 결과는 더 이상 시험이 아니기 때문이다.
"""

import argparse
import json
import os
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
from sigma_repair_agent.knowledge.store import Knowledge, build_knowledge, check_knowledge
from sigma_repair_agent.llm.client import OpenAICompatible, Recorded, load_responses
from sigma_repair_agent.llm.models import load_profiles
from sigma_repair_agent.logs.store import read_meta
from sigma_repair_agent.repair.episode import ItemRun, prepare, run_item
from sigma_repair_agent.repair.plain_rag import PlainRagFixer, method_name
from sigma_repair_agent.repair.prompt import CURRENT_PROMPT, PROMPTS
from sigma_repair_agent.repair.proposal import Fixer
from sigma_repair_agent.repair.rule_based import RuleBasedFixer
from sigma_repair_agent.scoring import score
from sigma_repair_agent.sigma.runner import ENGINE_VERSION, rule_digest, run_rule

RUNS = ROOT / "reports" / "runs"
RESPONSES = ROOT / "reports" / "llm"
RECORDINGS_REPORT = ROOT / "reports" / "baseline-recordings.json"
BENIGN_REPORT = ROOT / "reports" / "baseline-benign.json"
CACHE = ROOT / "data" / "cache"


_knowledge: dict[tuple[str, str], Knowledge] = {}


def knowledge(sigma: str, attack: str) -> Knowledge:
    """찾아볼 자료. 프로세스마다 한 번만 만든다."""
    if (sigma, attack) not in _knowledge:
        _knowledge[(sigma, attack)] = build_knowledge(load(), Path(sigma), Path(attack))
    return _knowledge[(sigma, attack)]


def run_name(method: str, withheld: list[str], llm: dict | None) -> str:
    if llm is None:
        return RuleBasedFixer(withheld).name
    return method_name(method, load_profiles()[llm["model"]], withheld, llm["prompt"])


def make_fixer(
    method: str, withheld: list[str], llm: dict | None = None, item_id: str = ""
) -> tuple[Fixer, Recorded | None]:
    if method == "rule_based":
        return RuleBasedFixer(withheld), None
    if method == "plain_rag" and llm is not None:
        profile = load_profiles()[llm["model"]]
        key = os.environ.get("SIGMA_REPAIR_LLM_API_KEY")
        server = OpenAICompatible(llm["url"], api_key=key) if llm["url"] else None
        # 서버에 물을 때는 문항마다 따로 쌓는다. 여러 프로세스가 한 파일에 쓰지 않게 한다.
        fresh = Path(llm["work"]) / f"{item_id}.jsonl" if server else None
        client = Recorded(server, fresh, known=load_responses([Path(llm["stored"])]))
        fixer = PlainRagFixer(
            client, profile, knowledge(llm["sigma"], llm["attack"]), withheld, llm["prompt"]
        )
        return fixer, client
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


def _record(run: ItemRun, recordings: list | None, calls: int | None) -> dict:
    return {
        **({} if calls is None else {"llm_calls": calls}),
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


def _work(job: tuple) -> tuple[str, dict, list]:
    item, method, withheld, sigma, files, benign, rec_store, rec_rows, out, llm = job
    base_rule = (Path(sigma) / item.rule).read_text(encoding="utf-8")
    workspace = prepare(item, Path(sigma), Path(files), Path(out) / "stores")
    fixer, client = make_fixer(method, withheld, llm, item.id)
    run = run_item(item, base_rule, fixer, workspace, benign)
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
    used = client.used if client is not None else []
    return item.id, _record(run, recordings, len(used) if client is not None else None), used


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--method", required=True, choices=["rule_based", "plain_rag"])
    parser.add_argument("--model", help="LLM을 쓰는 방식의 모델 (llm/models.yml의 이름)")
    parser.add_argument("--llm-url", help="OpenAI 호환 서버의 주소. 없으면 저장된 응답을 재생한다")
    parser.add_argument(
        "--attack", type=Path, default=CACHE / "attack-stix" / "enterprise-attack-20.2.json"
    )
    parser.add_argument("--withhold", nargs="*", default=[], metavar="변형종류")
    parser.add_argument("--split", required=True, choices=["dev", "eval"])
    parser.add_argument("--final", action="store_true", help="시험용을 돌린다")
    parser.add_argument("--benign", nargs="+", required=True, metavar="이름=저장소.sqlite")
    parser.add_argument("--recordings", type=Path, help="녹화의 프로세스 생성 이벤트 저장소")
    parser.add_argument("--sigma", type=Path, default=CACHE / "sigma")
    parser.add_argument("--files", type=Path, default=DEFAULT_FILES)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--check", action="store_true", help="커밋된 결과와 다르면 실패한다")
    parser.add_argument("--first", type=int, help="앞의 N문항만 돈다. 동작 확인용 모델에서만 된다")
    parser.add_argument(
        "--prompt",
        type=int,
        default=CURRENT_PROMPT,
        choices=sorted(PROMPTS),
        help="지시문의 판. 예전 판으로 받은 응답을 재생할 때만 바꾼다",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=CACHE / "runs",
        help="서버에서 받는 응답을 문항별로 쌓아 둘 폴더. 끊겨도 남는 곳이면 이어서 돈다",
    )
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
    llm = None
    runs_dir, responses_dir = RUNS, RESPONSES
    if args.method != "rule_based":
        if args.model not in load_profiles():
            print(f"--model은 {sorted(load_profiles())} 가운데 하나여야 한다", file=sys.stderr)
            return 2
        name = run_name(args.method, args.withhold, {"model": args.model, "prompt": args.prompt})
        if not load_profiles()[args.model].evaluation:
            # 동작 확인용 모델의 결과는 보고서 폴더에 두지 않는다.
            runs_dir = responses_dir = CACHE / "runs" / "not-for-evaluation"
        elif args.first:
            print("--first는 동작 확인용 모델에서만 쓴다. 평가는 문항 전부로 한다", file=sys.stderr)
            return 2
        llm = {
            "model": args.model,
            "prompt": args.prompt,
            "url": args.llm_url,
            "stored": str(responses_dir / f"{name}.{args.split}.jsonl"),
            "work": str(args.work_dir / f"{name}.{args.split}" / "responses"),
            "sigma": str(args.sigma),
            "attack": str(args.attack),
        }
        leaks = check_knowledge(knowledge(llm["sigma"], llm["attack"]), evalset)
        if leaks:
            print("\n".join(leaks), file=sys.stderr)
            return 1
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

    name = f"{run_name(args.method, args.withhold, llm)}.{args.split}"
    out = CACHE / "runs" / name
    items: tuple[Item, ...] = evalset.split(args.split)
    if args.first:
        if llm is None:
            print("--first는 동작 확인용 모델에서만 쓴다", file=sys.stderr)
            return 2
        items = items[: args.first]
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
            llm,
        )
        for item in items
    ]
    results, used = {}, []
    with Pool(args.jobs) as pool:
        for item_id, record, records in pool.imap_unordered(_work, jobs, chunksize=1):
            results[item_id] = record
            used += records
            if llm is not None and llm["url"]:
                print(f"  {len(results)}/{len(jobs)} 문항, LLM 호출 {len(used)}번", flush=True)
    used.sort(key=lambda r: (r.get("rule_id", ""), r["key"]))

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
    if llm is not None:
        profile = load_profiles()[args.model]
        report["model"] = {
            "name": profile.name,
            "served": profile.served,
            "source": profile.source,
            "revision": profile.revision,
        }
        report["prompt_version"] = args.prompt
        report["llm"] = {
            "calls": len(used),
            "seconds": round(sum(r["seconds"] for r in used), 1),
            "prompt_tokens": sum(r["prompt_tokens"] or 0 for r in used),
            "completion_tokens": sum(r["completion_tokens"] or 0 for r in used),
        }
    text = dump(report)
    target = runs_dir / f"{name}.json"
    if args.check:
        same = target.exists() and target.read_text(encoding="utf-8") == text
        print(f"{target.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    runs_dir.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    if llm is not None and llm["url"]:
        responses_dir.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(r, ensure_ascii=False, sort_keys=True) for r in used]
        Path(llm["stored"]).write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        print(f"wrote {llm['stored']}")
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
