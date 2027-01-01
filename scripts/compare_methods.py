"""방식끼리 같은 회차를 짝지어 견준다.

    uv run python scripts/compare_methods.py --split dev
    uv run python scripts/compare_methods.py --split eval --out reports/final-comparison.json

시험용을 열기 전에 정한 분석이다(docs/final-plan.md). 시험용 결과를 본 뒤에는 고치지 않는다.

- **분모는 원래 룰이 놓친 회차로 고정한다.** 방식마다 앞 회차에서 무엇을 채택했는지에 따라
  뒤 회차를 처음에 놓치는지가 달라져, 방식 자신의 분모로는 같은 회차끼리 견줄 수 없다.
- **고쳤다**는 것은 그 회차가 끝났을 때의 룰이 채점 로그를 전부 잡는 것이다. 채점 로그가 없는
  회차는 뺀다.
- 차이의 구간은 문항을 단위로 다시 뽑아(부트스트랩) 구한다. 한 문항의 회차끼리는 서로 독립이
  아니기 때문이다.
"""

import argparse
import json
import random
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from sigma_repair_agent.evalset.model import ROOT, load

RUNS = ROOT / "reports" / "runs"
VARIANTS = ROOT / "reports" / "baseline-variants.json"
MODEL = "qwen3-14b"
CRITERIA = 4
HIDDEN = ("rename", "relocate", "option_char", "quote_insert")  # 하나씩 숨기고 돌린 종류
RESAMPLES = 10_000

Key = tuple[str, str]  # (문항, 변형 종류). 한 문항에 같은 종류는 한 번뿐이다
Fixed = dict[Key, bool]


def report(method: str, split: str, hidden: str | None = None) -> dict[str, Any] | None:
    model = "" if method == "rule_based" else f".{MODEL}"
    kind = f"-{hidden}" if hidden else ""
    path = RUNS / f"{method}-c{CRITERIA}{model}{kind}.{split}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def missed_by_original(split: str) -> set[Key]:
    """원래 룰이 놓친 회차. 어느 방식도 돌리기 전에 정해진 값이다."""
    measured = json.loads(VARIANTS.read_text(encoding="utf-8"))["items"]
    return {
        (item.id, rnd.kind)
        for item in load().split(split)
        for rnd in item.rounds
        if rnd.scoring and not measured[item.id]["rounds"][rnd.kind]["repair"]["own"]
    }


def scoring_already_caught(split: str, missed: set[Key]) -> int:
    """놓친 회차 가운데, 고치지 않아도 채점 로그는 전부 잡는 회차. 아무것도 안 해도 얻는 수다."""
    measured = json.loads(VARIANTS.read_text(encoding="utf-8"))["items"]
    return sum(all(s["own"] for s in measured[i]["rounds"][k]["scoring"]) for i, k in missed)


def fixed(run: dict[str, Any], keys: Iterable[Key]) -> Fixed:
    """회차마다, 끝났을 때의 룰이 채점 로그를 전부 잡는가."""
    ends = {
        (item_id, rnd["kind"]): bool(rnd["scoring_hits"]) and all(rnd["scoring_hits"])
        for item_id, item in run["items"].items()
        for rnd in item["rounds"]
    }
    return {key: ends[key] for key in keys}


def interval(a: Fixed, b: Fixed) -> tuple[float, float]:
    """고친 비율의 차이(a - b)의 95% 구간. 문항을 다시 뽑는다."""
    items: dict[str, list[int]] = {}
    for key in a:
        row = items.setdefault(key[0], [0, 0])
        row[0] += a[key] - b[key]
        row[1] += 1
    rows = [tuple(row) for _, row in sorted(items.items())]
    draw = random.Random(0)  # noqa: S311  암호가 아니라 같은 결과를 다시 내려는 것이다
    diffs = []
    for _ in range(RESAMPLES):
        picked = draw.choices(rows, k=len(rows))
        diffs.append(sum(d for d, _ in picked) / sum(n for _, n in picked))
    diffs.sort()
    return diffs[int(RESAMPLES * 0.025)], diffs[int(RESAMPLES * 0.975) - 1]


def pair(a: Fixed, b: Fixed) -> dict[str, Any]:
    if not a:
        return {"rounds": 0}
    low, high = interval(a, b)
    return {
        "rounds": len(a),
        "a": sum(a.values()),
        "b": sum(b.values()),
        "only_a": sum(a[k] and not b[k] for k in a),
        "only_b": sum(b[k] and not a[k] for k in a),
        "difference": round((sum(a.values()) - sum(b.values())) / len(a), 4),
        "low": round(low, 4),
        "high": round(high, 4),
    }


def safety(run: dict[str, Any]) -> dict[str, int]:
    """고친 수와 따로 보는, 해를 끼친 수."""
    rounds = [r for item in run["items"].values() for r in item["rounds"]]
    pairs = [p for item in run["items"].values() for p in item["recordings"] or []]
    return {
        "adopted": sum(r["adopted"] for r in rounds),
        "adopted_but_missed_scoring": sum(
            r["adopted"] and bool(r["scoring_hits"]) and not all(r["scoring_hits"]) for r in rounds
        ),
        "earlier_attacks_lost": sum(r["earlier_lost"] for r in rounds),
        "benign_hits_added": sum(
            max(0, item["rounds"][-1]["benign_hits"] - item["benign_hits_before"])
            for item in run["items"].values()
            if item["rounds"]
        ),
        "recordings_lost": sum(p["lost"] > 0 for p in pairs),
        "recordings": len(pairs),
    }


def compare(split: str) -> dict[str, Any]:
    missed = missed_by_original(split)
    recent = {item.id for item in load().split(split) if item.recent}
    out: dict[str, Any] = {
        "split": split,
        "missed_by_original": len(missed),
        "caught_without_repair": scoring_already_caught(split, missed),
        "pairs": {},
    }

    def told(method: str) -> Fixed | None:
        run = report(method, split)
        return fixed(run, missed) if run else None

    def hidden(method: str) -> Fixed | None:
        """종류마다, 그 종류를 숨기고 돌린 실행에서 그 종류의 회차만 모은다."""
        made: Fixed = {}
        for kind in HIDDEN:
            run = report(method, split, kind)
            if run is None:
                return None
            made |= fixed(run, [k for k in missed if k[1] == kind])
        return made

    def add(name: str, a: Fixed | None, b: Fixed | None, keep: Callable[[Key], bool]) -> None:
        if a is not None and b is not None:
            out["pairs"][name] = pair(*({k: v for k, v in x.items() if keep(k)} for x in (a, b)))

    every = told("agent")
    for other in ("rule_based", "plain_rag", "retry_blind"):
        add(f"told: agent vs {other}", every, told(other), lambda k: True)
        add(f"told, 2026: agent vs {other}", every, told(other), lambda k: k[0] in recent)
    for other in ("rule_based", "plain_rag"):
        add(f"hidden: agent vs {other}", hidden("agent"), hidden(other), lambda k: True)
    for method in ("rule_based", "plain_rag", "agent"):
        add(f"{method}: told vs hidden", told(method), hidden(method), lambda k: k[1] in HIDDEN)
    out["safety"] = {
        f"{method}{'-' + kind if kind else ''}": safety(run)
        for method in ("rule_based", "plain_rag", "agent", "retry_blind")
        for kind in (None, *HIDDEN)
        if (run := report(method, split, kind)) is not None
    }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", required=True, choices=["dev", "eval"])
    parser.add_argument("--out", type=Path, help="결과를 쓸 파일")
    parser.add_argument("--check", action="store_true", help="그 파일과 비교만 한다")
    args = parser.parse_args()
    result = compare(args.split)
    print(
        f"원래 룰이 놓친 회차 {result['missed_by_original']}개"
        f" (고치지 않아도 채점 로그를 잡는 회차 {result['caught_without_repair']}개)"
    )
    for name, p in result["pairs"].items():
        if not p["rounds"]:
            print(f"{name}: 대상 없음")
            continue
        print(
            f"{name}: {p['a']}/{p['rounds']} 대 {p['b']}/{p['rounds']}, 한쪽만 {p['only_a']} 대"
            f" {p['only_b']}, 차이 {p['difference']:+.1%} ({p['low']:+.1%}~{p['high']:+.1%})"
        )
    for name, row in result["safety"].items():
        print(name, row)
    if args.out is None:
        return 0
    text = json.dumps(result, ensure_ascii=False, indent=1) + "\n"
    if args.check:
        same = args.out.read_text(encoding="utf-8") == text
        print(f"{args.out.name}: {'같다' if same else '커밋된 결과와 다르다'}")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
