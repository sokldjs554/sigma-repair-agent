"""고친 룰이 원래 찾던 명령을 더는 가리지 않게 됐는지 이웃 기록으로 본다.

    uv run python scripts/check_broadened.py            # 다시 세어 보고서를 쓴다
    uv run python scripts/check_broadened.py --check    # 커밋된 보고서와 같은지 본다

방법은 `repair/neighbours.py`에 있다. 끝난 실행의 마지막 룰에 대 본다. 기준 3판까지는 이 검사가
판정에 들어가지 않으므로 채점으로 읽을 수 있다. 4판은 판정에 넣었으므로 여기서 0이 나오는 것은
당연하고, 룰이 넓어지지 않았다는 근거가 되지 않는다.

고친 룰의 본문은 저장소에 없다. `make runs`로 재생하면 `data/cache/runs/`에 생긴다.
"""

import argparse
import json
import os
import re
import shutil
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_method import CACHE, RUNS
from stored_runs import ONE_CHANGED

from sigma_repair_agent.evalset.model import ROOT, load
from sigma_repair_agent.repair.neighbours import lost_words, neighbours_of
from sigma_repair_agent.sigma.runner import rule_digest, run_rule

REPORT = ROOT / "reports" / "broadened.json"
SIGMA = CACHE / "sigma"


def look(item_id: str) -> list[dict]:  # type: ignore[type-arg]
    item = next(i for i in load().split("dev") if i.id == item_id)
    base = (SIGMA / item.rule).read_text(encoding="utf-8")
    work = CACHE / "neighbours" / item_id
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    tests = neighbours_of(base, SIGMA / item.sample, work)
    rows, known = [], {}
    for path in sorted(RUNS.glob("*.dev.json")):
        digest = json.loads(path.read_text(encoding="utf-8"))["items"][item_id]["final_rule_sha256"]
        if digest == rule_digest(base):
            continue
        name = path.name.removesuffix(".json")
        rule = (CACHE / "runs" / name / "rules" / f"{item_id}.yml").read_text(encoding="utf-8")
        if rule_digest(rule) != digest:
            raise SystemExit(
                f"{name} {item_id}: 재생한 룰이 보고서와 다르다. replay_stored.py를 먼저"
            )
        if digest not in known:
            known[digest] = list(lost_words(rule, tests, run_rule))
        rows.append(
            {
                "run": name.removesuffix(".dev"),
                "item": item_id,
                "rule_sha256": digest,
                "tested": len(tests),
                "lost": known[digest],
            }
        )
    shutil.rmtree(work)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="커밋된 보고서와 비교만 한다")
    args = parser.parse_args()
    with Pool(os.cpu_count()) as pool:
        rows = [r for found in pool.imap(look, [i.id for i in load().split("dev")]) for r in found]
    rows.sort(key=lambda r: (r["run"], r["item"]))
    count: Counter[tuple[str, str]] = Counter()
    for r in rows:
        method = re.split(r"\.", r["run"])[0].split("-")
        if ONE_CHANGED.search(method[0]):
            continue
        name = "-".join(p for p in method if p in (method[0], "c2", "c3", "c4"))
        count[name, "못 잼" if not r["tested"] else "잃음" if r["lost"] else "지킴"] += 1
    for name in sorted({n for n, _ in count}):
        print(name, {end: count[name, end] for end in ("지킴", "잃음", "못 잼")})
    text = json.dumps(rows, ensure_ascii=False, indent=1) + "\n"
    if args.check:
        same = REPORT.read_text(encoding="utf-8") == text
        print(f"{REPORT.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    REPORT.write_text(text, encoding="utf-8")
    print(f"wrote {REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
