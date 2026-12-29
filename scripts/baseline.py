"""사람이 쓴 SigmaHQ 룰을 평가셋의 원본과 변형 로그에 그대로 돌린다.

룰은 고치지 않는다. 여기서 나온 결과가 "사람이 쓴 룰은 변형에 얼마나 버티는가"의
원자료이고, 뒤 단계에서 에이전트의 결과를 견줄 눈금이다. 점수는 여기서 매기지 않는다.

    uv run python scripts/baseline.py                                  # 변형 로그
    uv run python scripts/baseline.py --check                          # 커밋된 결과와 같은지
    uv run python scripts/baseline.py --benign win7=... win10=...      # 정상 로그 오탐까지

로그마다 두 가지를 적는다.
  own    : 그 문항의 룰이 걸렸는가
  others : 그 문항의 룰 말고, 등급이 medium 이상인 다른 룰이 몇 개 걸렸는가
"""

import argparse
import json
import sqlite3
import sys
from collections import defaultdict
from multiprocessing import Pool
from pathlib import Path

import yaml

from sigma_repair_agent.evalset.build import RULE_DIRS
from sigma_repair_agent.evalset.leakcheck import check
from sigma_repair_agent.evalset.model import (
    DEFAULT_FILES,
    DEFAULT_LOCK,
    ROOT,
    Evalset,
    load,
    verify_files,
)
from sigma_repair_agent.logs.starts import count_starts
from sigma_repair_agent.logs.store import build_store, read_meta
from sigma_repair_agent.sigma.runner import ENGINE_VERSION, Status, run_rule

VARIANTS_REPORT = ROOT / "reports" / "baseline-variants.json"
BENIGN_REPORT = ROOT / "reports" / "baseline-benign.json"
ALERT_LEVELS = frozenset({"medium", "high", "critical"})


def _run(job: tuple[str, str]) -> tuple[str | None, str | None, str, list[str]]:
    rule_path, store = job
    result = run_rule(Path(rule_path).read_text(encoding="utf-8"), Path(store))
    files = sorted({m.file_sha256 for m in result.matches})
    return result.rule_id, result.rule_level, result.status.value, files


def run_variants(evalset: Evalset, sigma: Path, files: Path, jobs: int) -> dict:
    store = files / "baseline.sqlite"
    store.unlink(missing_ok=True)
    logs = {item.sample_sha256: sigma / item.sample for item in evalset.items}
    logs_list = list(logs.values()) + sorted(files.glob("*.xml"))
    build_store(logs_list, store, name="evalset-baseline")

    rule_paths = [p for d in RULE_DIRS for p in sorted((sigma / d).rglob("*.yml"))]
    own_hits: dict[str, set[str]] = defaultdict(set)  # 룰 id → 걸린 로그
    alerts: dict[str, set[str]] = defaultdict(set)  # 로그 → medium 이상으로 걸린 룰
    statuses: dict[str, int] = defaultdict(int)
    with Pool(jobs) as pool:
        work = [(str(p), str(store)) for p in rule_paths]
        for rule_id, level, status, hit_files in pool.imap_unordered(_run, work, chunksize=16):
            statuses[status] += 1
            if rule_id is None:
                continue
            own_hits[rule_id].update(hit_files)
            if level in ALERT_LEVELS:
                for file_hash in hit_files:
                    alerts[file_hash].add(rule_id)

    def cell(item_id: str, file_hash: str) -> dict[str, object]:
        return {
            "own": file_hash in own_hits[item_id],
            "others": len(alerts[file_hash] - {item_id}),
        }

    items = {}
    for item in evalset.items:
        rounds = {
            rnd.kind: {
                "repair": cell(item.id, rnd.repair.sha256),
                "scoring": [cell(item.id, s.sha256) for s in rnd.scoring],
            }
            for rnd in item.rounds
        }
        items[item.id] = {"original": cell(item.id, item.sample_sha256), "rounds": rounds}
    store.unlink()
    return {
        "evalset_sha256": DEFAULT_LOCK.read_text(encoding="utf-8").split()[0],
        "sigma_commit": evalset.sources["sigma"],
        "engine_version": ENGINE_VERSION,
        "rules_run": len(rule_paths),
        "rule_statuses": dict(sorted(statuses.items())),
        "items": items,
    }


def _run_benign(job: tuple[str, str, str]) -> tuple[str, str, object]:
    item_id, rule_path, store = job
    result = run_rule(Path(rule_path).read_text(encoding="utf-8"), Path(store), timeout_s=300)
    if result.status is not Status.OK:
        return item_id, store, result.status.value
    return item_id, store, count_starts(Path(store), [m.event_row for m in result.matches])


def run_benign(evalset: Evalset, sigma: Path, stores: dict[str, Path], jobs: int) -> dict:
    sets = {}
    for name, path in stores.items():
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            meta = read_meta(db)
        sets[name] = {"logset_sha256": meta["logset_sha256"], "events": int(meta["events"])}
    names = {str(path): name for name, path in stores.items()}
    work = [
        (item.id, str(sigma / item.rule), str(path))
        for item in evalset.items
        for path in stores.values()
    ]
    items: dict[str, dict[str, object]] = defaultdict(dict)
    with Pool(jobs) as pool:
        for item_id, store, value in pool.imap_unordered(_run_benign, work, chunksize=4):
            items[item_id][names[store]] = value
    return {
        "evalset_sha256": DEFAULT_LOCK.read_text(encoding="utf-8").split()[0],
        "sigma_commit": evalset.sources["sigma"],
        "engine_version": ENGINE_VERSION,
        "sets": sets,
        "items": {k: dict(sorted(v.items())) for k, v in sorted(items.items())},
    }


def dump(report: dict) -> str:
    """문항 하나를 한 줄로 쓴다."""
    head = {k: v for k, v in report.items() if k != "items"}
    lines = [
        f"{json.dumps(k)}: {json.dumps(v, sort_keys=True)}"
        for k, v in sorted(report["items"].items())
    ]
    return json.dumps(head, sort_keys=True)[:-1] + ', "items": {\n' + ",\n".join(lines) + "\n}}\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sigma", type=Path, default=ROOT / "data/cache/sigma")
    parser.add_argument("--files", type=Path, default=DEFAULT_FILES)
    parser.add_argument("--benign", nargs="*", default=[], metavar="이름=저장소.sqlite")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--check", action="store_true", help="커밋된 결과와 다르면 실패한다")
    args = parser.parse_args()

    evalset = load()
    verify_files(evalset, args.files)
    problems = check(evalset)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    with (args.sigma / "tests" / "thor.yml").open(encoding="utf-8") as fh:
        yaml.safe_load(fh)  # 룰 저장소가 제대로 받아졌는지

    outputs = [(VARIANTS_REPORT, dump(run_variants(evalset, args.sigma, args.files, args.jobs)))]
    if args.benign:
        stores = {n: Path(p) for n, p in (pair.split("=", 1) for pair in args.benign)}
        outputs.append((BENIGN_REPORT, dump(run_benign(evalset, args.sigma, stores, args.jobs))))
    failed = False
    for path, text in outputs:
        if args.check:
            same = path.exists() and path.read_text(encoding="utf-8") == text
            print(f"{path.name}: {'같다' if same else '커밋된 결과와 다르다'}")
            failed |= not same
        else:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
