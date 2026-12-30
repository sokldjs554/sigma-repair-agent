"""고친 룰이 원래 찾던 명령을 더는 가리지 않게 됐는지 이웃 기록으로 본다.

    uv run python scripts/check_broadened.py            # 다시 세어 보고서를 쓴다
    uv run python scripts/check_broadened.py --check    # 커밋된 보고서와 같은지 본다

룰이 너무 넓어졌는지는 정상 로그에 관련된 기록이 있어야만 드러난다. 그래서 이웃 기록을 만든다.
원본 공격 이벤트의 명령줄에서 원래 룰이 찾던 말 하나(예: `/disable`)의 글자만 뜻 없는 글자로
바꾼 **합성 기록**이다. 원래 룰은 걸리지 않는데 고친 룰이 걸리면 그 조건을 잃은 것이다.

- 명령줄의 조건만 본다. 파일 이름이나 폴더의 조건은 변형에 맞춰 푸는 것이 옳을 수 있다.
- 바꿔도 원래 룰이 여전히 걸리는 말은 꼭 필요한 조건이 아니므로 세지 않는다.
- 끝난 실행의 마지막 룰을 채점할 때만 쓴다. 판정이나 모델에 주는 글에는 들어가지 않는다.

고친 룰의 본문은 저장소에 없다. `make runs`로 재생하면 `data/cache/runs/`에 생긴다.
"""

import argparse
import json
import os
import re
import shutil
import sqlite3
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_method import CACHE, RUNS
from stored_runs import ONE_CHANGED

from sigma_repair_agent.evalset.model import ROOT, load
from sigma_repair_agent.logs.store import build_store
from sigma_repair_agent.repair.condition import split_groups
from sigma_repair_agent.repair.copied import _values
from sigma_repair_agent.sigma.runner import Status, rule_digest, run_rule

REPORT = ROOT / "reports" / "broadened.json"
SIGMA = CACHE / "sigma"


def searched_words(rule: str) -> list[str]:
    """원래 룰의 찾는 쪽이 명령줄에서 찾는 말들."""
    detection = yaml.safe_load(rule)["detection"]
    values = _values(detection, split_groups(detection)[0])
    return [str(v) for key, v in values if key.split("|")[0] == "CommandLine" and "|re" not in key]


def blank(command: str, word: str) -> str:
    """`command`에 있는 `word`의 글자와 숫자를 모두 q로 바꾼다. 기호는 그대로 둔다."""
    pattern = re.escape(word.strip("*")).replace(r"\*", ".*").replace(r"\?", ".")
    # `windash`는 옵션 앞의 기호가 달라도 맞는다
    pattern = re.sub(r"^(?:\\-|/)", "[-/]", pattern)
    return re.sub(pattern, lambda m: re.sub(r"\w", "q", m[0]), command, flags=re.IGNORECASE)


def neighbours(rule: str, store: Path, work: Path) -> list[tuple[str, Path]]:
    """(바꾼 말, 이웃 기록의 저장소). 원래 룰이 걸리지 않게 된 것만 돌려준다."""
    with sqlite3.connect(store) as db:
        events = [(n, json.loads(text)) for n, text in db.execute("select id, data from event")]
    db.close()
    made: list[tuple[str, Path]] = []
    for word in dict.fromkeys(searched_words(rule)):
        changed = [
            (json.dumps({**data, "CommandLine": near}, ensure_ascii=False), number)
            for number, data in events
            if isinstance(before := data.get("CommandLine"), str)
            and (near := blank(before, word)) != before
        ]
        if not changed:
            continue  # 명령줄에 없는 말이다
        target = work / f"{len(made)}.sqlite"
        shutil.copyfile(store, target)
        with sqlite3.connect(target) as db:
            db.executemany("update event set data = ? where id = ?", changed)
        db.close()
        result = run_rule(rule, target)
        if result.status is Status.OK and not result.matches:
            made.append((word, target))
        else:
            target.unlink()
    return made


def look(item_id: str) -> list[dict]:  # type: ignore[type-arg]
    item = next(i for i in load().split("dev") if i.id == item_id)
    base = (SIGMA / item.rule).read_text(encoding="utf-8")
    work = CACHE / "neighbours" / item_id
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    store = work / "original.sqlite"
    build_store([SIGMA / item.sample], store, name="original")
    tests = neighbours(base, store, work)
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
            known[digest] = [word for word, near in tests if run_rule(rule, near).matches]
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
        name = "-".join(p for p in method if p in (method[0], "c2", "c3"))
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
