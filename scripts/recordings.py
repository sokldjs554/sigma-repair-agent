"""사람이 쓴 룰을 다른 사람이 따로 녹화한 공개 공격 로그에 그대로 돌린다.

룰이 걸린 (문항, 녹화) 쌍이 나중에 쓸 회귀 확인의 대상이다. 고친 룰이 그 녹화에서
원래 잡던 이벤트를 여전히 잡는지 본다. 녹화는 수정 과정에 보여 주지 않는다.

    uv run python scripts/recordings.py            # 받고, 돌리고, 보고서를 쓴다
    uv run python scripts/recordings.py --check    # 커밋된 보고서와 같은지

녹화 본문은 모두 3.4GB다. CI에서는 돌리지 않는다. 프로세스 생성 이벤트만 담은 저장소
(`data/cache/recordings/process.sqlite`)는 남겨 둔다. 고친 룰의 회귀 확인이 같은 저장소를 쓴다.
"""

import argparse
import json
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

from baseline import dump

from sigma_repair_agent.data.fetch import DEFAULT_MANIFEST, fetch_git
from sigma_repair_agent.data.manifest import GitSource, load_manifest
from sigma_repair_agent.evalset.leakcheck import check
from sigma_repair_agent.evalset.model import DEFAULT_LOCK, ROOT, Evalset, load
from sigma_repair_agent.evalset.recordings import (
    Recording,
    cached,
    closeness,
    extract_process_events,
    fetch,
    list_recordings,
    withhold_from_dev,
)
from sigma_repair_agent.logs.readers import UnsupportedLogFormat, detect_format
from sigma_repair_agent.logs.store import build_store
from sigma_repair_agent.sigma.runner import ENGINE_VERSION, run_rule

REPORT = ROOT / "reports" / "baseline-recordings.json"
CACHE = ROOT / "data" / "cache"


def _extract(job: tuple[str, str]) -> tuple[str, int | None]:
    source, target = Path(job[0]), Path(job[1])
    try:
        detect_format(source)
    except UnsupportedLogFormat:
        return source.stem, None
    return source.stem, extract_process_events(source, target)


def _run(job: tuple[str, str, str]) -> tuple[str, str, dict[str, int]]:
    item_id, rule_path, store = job
    result = run_rule(Path(rule_path).read_text(encoding="utf-8"), Path(store), timeout_s=300)
    hits = Counter(Path(m.file_name).stem for m in result.matches)
    return item_id, result.status.value, dict(hits)


def measure(
    evalset: Evalset, recordings: list[Recording], sigma: Path, work: Path, jobs: int
) -> dict:
    raw = work / "raw"
    process = work / "process"
    process.mkdir(parents=True, exist_ok=True)
    for old in process.glob("*.xml"):
        old.unlink()
    extract_jobs = [(str(cached(r, raw)), str(process / f"{r.sha256}.xml")) for r in recordings]
    with Pool(jobs) as pool:
        extracted = dict(pool.map(_extract, extract_jobs, chunksize=4))
    unreadable = sorted(r.path for r in recordings if extracted[r.sha256] is None)
    usable = [r for r in recordings if extracted[r.sha256]]

    store = work / "process.sqlite"
    store.unlink(missing_ok=True)
    summary = build_store([process / f"{r.sha256}.xml" for r in usable], store, name="recordings")

    by_hash = {r.sha256: r for r in usable}
    statuses: Counter[str] = Counter()
    hits: dict[str, dict[str, int]] = {}
    run_jobs = [(item.id, str(sigma / item.rule), str(store)) for item in evalset.items]
    with Pool(jobs) as pool:
        for item_id, status, found in pool.imap_unordered(_run, run_jobs, chunksize=4):
            statuses[status] += 1
            hits[item_id] = found

    splits = {item.id: item.split for item in evalset.items}
    kept, withheld = withhold_from_dev(hits, splits)
    items = {}
    for item in evalset.items:
        rows = [
            {
                "recording": by_hash[sha].path,
                "sha256": sha,
                "closeness": closeness(item.techniques, by_hash[sha].techniques),
                "events": n,
            }
            for sha, n in kept[item.id].items()
        ]
        items[item.id] = sorted(rows, key=lambda row: str(row["recording"]))
    return {
        "evalset_sha256": DEFAULT_LOCK.read_text(encoding="utf-8").split()[0],
        "sigma_commit": evalset.sources["sigma"],
        "engine_version": ENGINE_VERSION,
        "recordings": {
            "listed": len(recordings),
            "bytes": sum(r.size for r in recordings),
            "unreadable": unreadable,
            "without_process_events": sum(1 for r in recordings if extracted[r.sha256] == 0),
            "process_events": summary.events,
            "process_logset_sha256": summary.logset_sha256,
            "process_events_unreadable": summary.unreadable,
        },
        "rule_statuses": dict(sorted(statuses.items())),
        "withheld_from_dev": withheld,
        "items": items,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sigma", type=Path, default=CACHE / "sigma")
    parser.add_argument("--work", type=Path, default=CACHE / "recordings")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--check", action="store_true", help="커밋된 결과와 다르면 실패한다")
    args = parser.parse_args()

    evalset = load()
    problems = check(evalset)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    source = load_manifest(ROOT / DEFAULT_MANIFEST).get("attack-data")
    assert isinstance(source, GitSource)
    index = fetch_git(source, CACHE)
    recordings = list_recordings(index)
    fetch(recordings, str(source.url), source.commit, args.work / "raw")

    report = measure(evalset, recordings, args.sigma, args.work, args.jobs)
    report["attack_data_commit"] = source.commit
    text = dump(report)
    if args.check:
        same = REPORT.exists() and REPORT.read_text(encoding="utf-8") == text
        print(f"{REPORT.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    REPORT.write_text(text, encoding="utf-8")
    pairs = sum(len(v) for v in json.loads(text)["items"].values())
    print(f"wrote {REPORT} (문항과 녹화의 쌍 {pairs}개)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
