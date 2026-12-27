"""수정 방식들을 돌린 결과(`reports/runs/`)를 `docs/repair.md`의 표로 옮긴다.

uv run python scripts/render_runs.py           # 문서를 고쳐 쓴다
uv run python scripts/render_runs.py --check   # 문서가 결과와 같은지만 본다
"""

import json
import sys
from collections import Counter

from render_baseline import BENIGN, LABELS, SPLITS, VARIANTS, _rate

from sigma_repair_agent.evalset.model import ROOT, load
from sigma_repair_agent.evalset.outcomes import human_rule_outcomes, outcomes_of_run
from sigma_repair_agent.scoring import score

RUNS = ROOT / "reports" / "runs"
DOC = ROOT / "docs" / "repair.md"
BEGIN, END = "<!-- runs:begin -->", "<!-- runs:end -->"
METHODS = {"rule_based": "규칙 기반"}
STEPS = {"exact": "놓친 이벤트를 그대로 더함", **{k: f"{v} 규칙" for k, v in LABELS.items()}}


def _load(split: str) -> dict[tuple[str, tuple[str, ...]], dict]:
    runs = {}
    for path in sorted(RUNS.glob(f"*.{split}.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        runs[(report["method"], tuple(report["withheld"]))] = report
    return runs


def _pairs(report: dict, levels: set[str]) -> str:
    rows = [r for item in report["items"].values() for r in item["recordings"] or []]
    rows = [r for r in rows if r["closeness"] in levels]
    if not report["recordings_measured"]:
        return "재지 않음"
    return f"{sum(r['lost'] == 0 for r in rows)}/{len(rows)}" if rows else "대상 없음"


def summary(split: str, runs: dict, evalset, variants: dict, benign: dict) -> list[str]:  # type: ignore[no-untyped-def]
    lines = [
        f"**{SPLITS[split]} 문항 {len(evalset.split(split))}개, 전체 회차**",
        "",
        "| 방식 | 수정 전 탐지율 | 수정 후 탐지율 | 예전 공격을 다시 놓친 비율 | 늘어난 오탐"
        " | 녹화 유지 (기법 같음) | 녹화 유지 (그 밖) |",
        "|---|---|---|---|---|---|---|",
    ]
    human = score(human_rule_outcomes(evalset, variants, benign, items=lambda i: i.split == split))
    lines.append(
        f"| 사람이 쓴 룰 (고치지 않음) | {_rate(human.first_detection)} |"
        f" {_rate(human.after_fix_detection)} | {_rate(human.regression)} |"
        f" {human.benign_added} | 해당 없음 | 해당 없음 |"
    )
    for (method, withheld), report in runs.items():
        if withheld:
            continue
        card = score(outcomes_of_run(report))
        lines.append(
            f"| {METHODS[method]} | {_rate(card.first_detection)} |"
            f" {_rate(card.after_fix_detection)} | {_rate(card.regression)} | {card.benign_added} |"
            f" {_pairs(report, {'same', 'parent'})} | {_pairs(report, {'other'})} |"
        )
    return lines


def rotation(split: str, runs: dict, evalset) -> list[str]:  # type: ignore[no-untyped-def]
    lines = [
        f"**{SPLITS[split]}, 처음에 놓친 회차만: 그 종류를 알려 줬을 때와 알려 주지 않았을 때**",
        "",
        "| 방식 | 변형 종류 | 처음에 놓친 회차 | 알려 줌: 수정 후 탐지율"
        " | 알려 주지 않음: 수정 후 탐지율 |",
        "|---|---|---|---|---|",
    ]
    for (method, withheld), told in runs.items():
        if withheld:
            continue
        for kind in evalset.kinds:
            hidden = runs.get((method, (kind,)))

            def missed(rnd: dict, kind: str = kind) -> bool:
                return rnd["kind"] == kind and not rnd["first_hit"]

            count = sum(missed(r) for item in told["items"].values() for r in item["rounds"])
            if hidden is None:
                note = "알려 줄 규칙이 없다" if count else "놓친 회차가 없다"
                with_rule = _rate(score(outcomes_of_run(told, rounds=missed)).after_fix_detection)
                lines.append(
                    f"| {METHODS[method]} | {LABELS[kind]} | {count} |"
                    f" {with_rule if count else '해당 없음'} | {note} |"
                )
                continue
            same = sum(missed(r) for item in hidden["items"].values() for r in item["rounds"])
            if same != count:
                raise SystemExit(f"{kind}: the two runs disagree on which rounds were missed")
            cells = [
                _rate(score(outcomes_of_run(run, rounds=missed)).after_fix_detection)
                for run in (told, hidden)
            ]
            lines.append(
                f"| {METHODS[method]} | {LABELS[kind]} | {count} | {cells[0]} | {cells[1]} |"
            )
    return lines


def adopted(split: str, runs: dict) -> list[str]:
    lines = [
        f"**{SPLITS[split]}, 놓친 회차에서 무엇이 채택됐는가 (모든 종류를 알려 준 실행)**",
        "",
        "| 방식 | 채택된 수정 | 회차 | 그중 채점 로그를 전부 잡은 회차 |",
        "|---|---|---|---|",
    ]
    for (method, withheld), report in runs.items():
        if withheld:
            continue
        total: Counter[str] = Counter()
        good: Counter[str] = Counter()
        for item in report["items"].values():
            for rnd in item["rounds"]:
                if rnd["first_hit"]:
                    continue
                last = rnd["attempts"][-1] if rnd["attempts"] else None
                label = STEPS[last["steps"][-1]] if rnd["adopted"] and last else "채택 없음"
                total[label] += 1
                good[label] += bool(rnd["scoring_hits"]) and all(rnd["scoring_hits"])
        for label, count in total.most_common():
            lines.append(f"| {METHODS[method]} | {label} | {count} | {good[label]} |")
    return lines


def render() -> str:
    evalset = load()
    variants = json.loads(VARIANTS.read_text(encoding="utf-8"))
    benign = json.loads(BENIGN.read_text(encoding="utf-8"))
    body: list[str] = []
    for split in SPLITS:
        runs = _load(split)
        if not runs:
            continue
        locks = {r["evalset_sha256"] for r in runs.values()} | {variants["evalset_sha256"]}
        if len(locks) != 1:
            raise SystemExit("the runs and the baseline were made from different evalsets")
        for block in (
            summary(split, runs, evalset, variants, benign),
            rotation(split, runs, evalset),
            adopted(split, runs),
        ):
            body += [*block, ""]
    head = f"평가셋 해시 `{variants['evalset_sha256'][:12]}`. 괄호 안은 (센 것/전체, 95% 구간)이다."
    return "\n".join([head, "", *body]).rstrip() + "\n"


def main() -> int:
    text = DOC.read_text(encoding="utf-8")
    start, end = text.index(BEGIN) + len(BEGIN), text.index(END)
    updated = text[:start] + "\n" + render() + text[end:]
    if "--check" in sys.argv:
        if updated != text:
            print("docs/repair.md가 결과와 다르다", file=sys.stderr)
            return 1
        print("docs/repair.md가 결과와 같다")
        return 0
    DOC.write_text(updated, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
