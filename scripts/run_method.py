"""수정 방식 하나를 평가셋의 회차 시나리오에 끝까지 돌린다.

    uv run python scripts/run_method.py --method rule_based --split dev \\
        --benign win7=data/cache/stores/win7.sqlite win10=data/cache/stores/win10.sqlite
    uv run python scripts/run_method.py --method rule_based --withhold quote_insert --split dev ...
    uv run python scripts/run_method.py --method plain_rag --model qwen3-14b \\
        --llm-url http://127.0.0.1:11434/v1 --split dev ...
    uv run python scripts/run_method.py --method agent --model qwen3-14b ...
    uv run python scripts/run_method.py --method retry_blind --model qwen3-14b ...

방식 이름: `rule_based`(규칙 기반), `plain_rag`(일반 RAG, 한 번 묻는다), `agent`(실행 결과를
돌려주고 다시 쓰게 한다), `retry_blind`(같은 횟수를 묻되 결과는 알려 주지 않는다). 에이전트의
설정을 바꾼 것은 이름 뒤에 붙는다: `agent_outcome`(부분별 결과를 뺀다), `agent_f1`(돌려주는 글의
예전 판), `agent_lookups`(조회 도구를 준다), `agent_lookups_t3`(답
하나에서 조회를 셋까지만 실행하던 첫 실행의 설정), `agent_nohistory`(앞 회차의 수정을 알려 주지
않는다), `agent_nosearch`(찾아온 자료를 주지 않는다), `agent_n2`(수정안을 두 번까지 받는다).

`--criteria`는 채택 기준의 판이다. 2판은 놓친 이벤트에서 옮겨 적은 값이 있는 수정을 보류한다.
3판은 거기에 더해, 놓친 이벤트에서 본 자리에만 차이를 허용한 정규식도 보류한다.
4판(지금)은 원래 룰이 찾던 말을 더는 가리지 않는 수정도 보류한다.
1판은 그 검사가 생기기 전의 기준이고, 그때 돌린 실행을 재생할 때만 쓴다. 2판으로 돌린 실행은
이름에 `-c2`가 붙고, 3판과 4판도 같은 식이다.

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
from dataclasses import replace
from multiprocessing import Pool
from pathlib import Path

from baseline import dump

from sigma_repair_agent.agent.graph import CONTEXT_TOKENS, Options
from sigma_repair_agent.agent.routing import route
from sigma_repair_agent.agent.solver import AgentSolver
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
from sigma_repair_agent.repair.episode import ItemRun, Solver, prepare, run_item
from sigma_repair_agent.repair.plain_rag import PlainRagFixer, method_name
from sigma_repair_agent.repair.prompt import CURRENT_PROMPT, PROMPTS
from sigma_repair_agent.repair.proposal import Fixer
from sigma_repair_agent.repair.rule_based import RuleBasedFixer
from sigma_repair_agent.scoring import score
from sigma_repair_agent.sigma.runner import ENGINE_VERSION, rule_digest, run_rule
from sigma_repair_agent.tools.base import Scope
from sigma_repair_agent.tools.registry import find

RUNS = ROOT / "reports" / "runs"
RESPONSES = ROOT / "reports" / "llm"
RECORDINGS_REPORT = ROOT / "reports" / "baseline-recordings.json"
BENIGN_REPORT = ROOT / "reports" / "baseline-benign.json"
CACHE = ROOT / "data" / "cache"


CRITERIA = 4  # 채택 기준의 지금 판

_knowledge: dict[tuple[str, str], Knowledge] = {}


def knowledge(sigma: str, attack: str) -> Knowledge:
    """찾아볼 자료. 프로세스마다 한 번만 만든다."""
    if (sigma, attack) not in _knowledge:
        _knowledge[(sigma, attack)] = build_knowledge(load(), Path(sigma), Path(attack))
    return _knowledge[(sigma, attack)]


def run_name(method: str, withheld: list[str], llm: dict | None, criteria: int) -> str:
    if criteria != 1:
        method = f"{method}-c{criteria}"
    if llm is None:
        return "-".join([method, *sorted(withheld)])
    return method_name(method, load_profiles()[llm["model"]], withheld, llm["prompt"])


def plain_rag_answers(llm: dict, split: str, criteria: int = 1) -> Path:
    """같은 모델, 같은 조건으로 일반 RAG가 받아 둔 응답의 파일."""
    name = run_name("plain_rag", llm["withheld"], llm, criteria)
    return Path(llm["stored"]).parent / f"{name}.{split}.jsonl"


def checks(criteria: int) -> dict[str, bool]:
    """그 판의 기준에서 켜는 검사."""
    return {
        "check_copied": criteria >= 2,
        "check_options": criteria >= 3,
        "check_conditions": criteria >= 4,
    }


def earlier_answers(method: str, llm: dict, split: str, criteria: int = 2) -> list[str]:
    """이 실행보다 먼저 받아 둔 답의 파일들. 같은 질문은 다시 묻지 않고 그 답을 쓴다.

    그래야 두 실행의 차이가 바꾼 것에서만 난다. 기준만 다른 앞선 판의 실행이 그렇고, 에이전트에서
    이력, 검색, 횟수만 바꾼 실행이 그렇다. 뒤에 있는 파일의 답이 앞선다.
    """
    folder = Path(llm["stored"]).parent
    methods = []
    options = Options.from_method(method, llm["prompt"])
    if options is not None:
        full = replace(options, limit=Options().limit)
        for whole in (replace(full, history=True, search=True), full):
            if whole != options and (whole.method(), 1) not in methods:
                methods += [(whole.method(), c) for c in range(1, max(criteria, 2) + 1)]
    before = [(method, c) for c in range(1, max(criteria, 2))]
    names = [run_name(m, llm["withheld"], llm, c) for m, c in [*methods, *before]]
    return [
        str(plain_rag_answers(llm, split)),
        *(str(folder / f"{name}.{split}.jsonl") for name in names),
    ]


def make_fixer(
    method: str, withheld: list[str], llm: dict | None = None, item_id: str = ""
) -> tuple[Fixer | Solver, Recorded | None]:
    if method == "rule_based":
        return RuleBasedFixer(withheld), None
    options = Options.from_method(method, llm["prompt"]) if llm is not None else None
    if llm is not None and (method == "plain_rag" or options is not None):
        profile = load_profiles()[llm["model"]]
        key = os.environ.get("SIGMA_REPAIR_LLM_API_KEY")
        server = OpenAICompatible(llm["url"], api_key=key) if llm["url"] else None
        # 서버에 물을 때는 문항마다 따로 쌓는다. 여러 프로세스가 한 파일에 쓰지 않게 한다.
        fresh = Path(llm["work"]) / f"{item_id}.jsonl" if server else None
        stored = [Path(llm["stored"])]
        if options is not None:
            # 에이전트의 첫 질문은 일반 RAG의 질문과 같다. 같은 질문은 다시 묻지 않고 일반 RAG가
            # 받아 둔 답을 쓴다. 그래야 두 방식의 차이가 첫 답이 아니라 그 뒤에서만 난다.
            stored.insert(0, Path(llm["plain"]))
        # 같은 요청의 답이 여럿이면 뒤의 파일, 곧 이 실행 자신의 답을 쓴다.
        stored = [*(Path(p) for p in llm.get("before", [])), *stored]
        client = Recorded(server, fresh, known=load_responses(stored))
        docs = knowledge(llm["sigma"], llm["attack"])
        if options is not None:
            return AgentSolver(client, profile, docs, withheld, options), client
        return PlainRagFixer(client, profile, docs, withheld, llm["prompt"]), client
    raise SystemExit(f"unknown method: {method}")


def _attempt(attempt, criteria: int) -> dict:  # type: ignore[no-untyped-def]
    decision = attempt.decision
    return {
        # 2판에서는 보류의 이유가 둘 이상일 수 있어 사유를 전부 적는다
        **({"reasons": list(decision.reasons)} if decision and criteria != 1 else {}),
        "steps": [step.recipe for step in attempt.proposal.steps],
        "rule_sha256": rule_digest(attempt.proposal.rule),
        "problems": list(attempt.problems),
        "verdict": decision.verdict.value if decision else None,
        "reason": decision.reasons[0] if decision and decision.reasons else None,
    }


def _record(run: ItemRun, recordings: list | None, calls: int | None, criteria: int) -> dict:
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
                "attempts": [_attempt(a, criteria) for a in t.attempts],
                # 에이전트만 적는다: 회차가 어떻게 끝났는지와, 그래프가 지나간 단계
                **({"ending": t.ending, "log": list(t.log)} if t.ending else {}),
            }
            for t in run.rounds
        ],
    }


def _work(job: tuple) -> tuple[str, dict, list]:
    item, method, withheld, sigma, files, benign, rec_store, rec_rows, out, llm, criteria = job
    base_rule = (Path(sigma) / item.rule).read_text(encoding="utf-8")
    workspace = prepare(item, Path(sigma), Path(files), Path(out) / "stores")
    fixer, client = make_fixer(method, withheld, llm, item.id)
    run = run_item(item, base_rule, fixer, workspace, benign, **checks(criteria))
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
    return (
        item.id,
        _record(run, recordings, len(used) if client is not None else None, criteria),
        used,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--method", required=True, help="방식 이름. 위 설명을 본다")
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
        "--criteria",
        type=int,
        default=CRITERIA,
        choices=(1, 2, 3, 4),
        help="채택 기준의 판. 위 설명을 본다",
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
    if args.split == "eval" and (args.criteria, args.prompt) != (CRITERIA, CURRENT_PROMPT):
        print("시험용은 지금의 채택 기준과 지시문으로만 돌린다", file=sys.stderr)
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
    options = Options.from_method(args.method, args.prompt)
    if options is not None and not options.search and args.withhold:
        print("찾아온 자료를 주지 않는 방식에는 숨길 자료가 없다", file=sys.stderr)
        return 2
    if args.method not in ("rule_based", "plain_rag") and options is None:
        print(f"모르는 방식: {args.method}", file=sys.stderr)
        return 2
    if options is not None:
        try:
            route([], options.limit)
        except NotImplementedError:
            print("분기 함수(U4)가 아직 구현되지 않았다. docs/tasks/U4.md를 본다", file=sys.stderr)
            return 2
        except Exception:  # noqa: BLE001, S110  구현돼 있으면 빈 입력에서 다른 오류가 날 수 있다
            pass
    if options is not None and options.lookups:
        try:
            find("field_values").run(Scope({}, frozenset()), None)
        except NotImplementedError:
            print("조회 도구 field_values(U5)가 아직 구현되지 않았다", file=sys.stderr)
            return 2
        except Exception:  # noqa: BLE001, S110  구현돼 있으면 빈 입력에서 다른 오류가 난다
            pass
    if args.method != "rule_based":
        if args.model not in load_profiles():
            print(f"--model은 {sorted(load_profiles())} 가운데 하나여야 한다", file=sys.stderr)
            return 2
        name = run_name(
            args.method, args.withhold, {"model": args.model, "prompt": args.prompt}, args.criteria
        )
        if not load_profiles()[args.model].evaluation:
            # 동작 확인용 모델의 결과는 보고서 폴더에 두지 않는다.
            runs_dir = responses_dir = CACHE / "runs" / "not-for-evaluation"
        elif args.first:
            print("--first는 동작 확인용 모델에서만 쓴다. 평가는 문항 전부로 한다", file=sys.stderr)
            return 2
        llm = {
            "model": args.model,
            "prompt": args.prompt,
            "withheld": list(args.withhold),
            "url": args.llm_url,
            "stored": str(responses_dir / f"{name}.{args.split}.jsonl"),
            "work": str(args.work_dir / f"{name}.{args.split}" / "responses"),
            "sigma": str(args.sigma),
            "attack": str(args.attack),
        }
        llm["plain"] = str(plain_rag_answers(llm, args.split, args.criteria))
        llm["before"] = earlier_answers(args.method, llm, args.split, args.criteria)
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

    name = f"{run_name(args.method, args.withhold, llm, args.criteria)}.{args.split}"
    if args.split == "eval" and not args.check and (runs_dir / f"{name}.json").exists():
        # 시험용은 한 번만 잰다. 이미 있는 결과는 --check로 비교만 한다.
        print(f"{name}: 시험용 결과가 이미 있다. 덮어쓰지 않는다", file=sys.stderr)
        return 2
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
            args.criteria,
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
        **({} if args.criteria == 1 else {"criteria": args.criteria}),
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
        if options is not None:
            shared = set(load_responses([Path(llm["before"][0]), Path(llm["plain"])]))
            report["agent"] = {
                "feedback": options.feedback.value,
                "feedback_version": options.feedback_version,
                "lookups": options.lookups,
                "history": options.history,
                **({} if options.search else {"search": False}),
                "proposals": options.limit,
            }
            # 일반 RAG와 같은 질문이라 그 답을 그대로 쓴 호출의 수
            report["llm"]["shared_with_plain_rag"] = sum(r["key"] in shared for r in used)
            # 모델 서버는 문맥 한도를 넘는 요청의 앞부분을 말없이 잘라 낸다. 그런 요청이 있었는지
            # 보려고, 가장 긴 질문의 토큰 수와 "질문 + 답의 몫"이 한도를 넘는 요청의 수를 적는다.
            asked = [r["prompt_tokens"] or 0 for r in used]
            limit = load_profiles()[llm["model"]].max_tokens
            report["llm"]["largest_prompt_tokens"] = max(asked, default=0)
            report["llm"]["context_tokens"] = CONTEXT_TOKENS
            report["llm"]["requests_over_context"] = sum(n + limit > CONTEXT_TOKENS for n in asked)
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
    print(f"wrote {target}")
    if args.split == "eval" and llm is not None and llm["url"]:
        print("시험용의 점수는 모든 묶음을 받은 뒤에 한꺼번에 낸다")
        return 0
    card = score(outcomes_of_run(report))
    print(f"수정 전 탐지율 {card.first_detection}")
    print(f"수정 후 탐지율 {card.after_fix_detection}")
    print(f"회귀 {card.regression}  늘어난 오탐 {card.benign_added}")
    for note in card.notes:
        print(f"  {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
