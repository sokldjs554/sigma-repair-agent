"""평가셋의 구성과 사람이 쓴 룰의 결과를 docs/evalset.md의 표로 옮긴다.

    uv run python scripts/render_baseline.py          # 문서를 고친다
    uv run python scripts/render_baseline.py --check  # 문서가 보고서와 다르면 실패한다

점수표는 채점 함수(U2)가 만든다. 구현 전에는 원자료 집계만 나온다.
"""

import json
import sys
from collections.abc import Callable

from sigma_repair_agent.evalset.model import ROOT, Evalset, Item, Round, load
from sigma_repair_agent.evalset.outcomes import human_rule_outcomes
from sigma_repair_agent.scoring import Rate, score

DOC = ROOT / "docs" / "evalset.md"
VARIANTS = ROOT / "reports" / "baseline-variants.json"
BENIGN = ROOT / "reports" / "baseline-benign.json"
BEGIN, END = "<!-- baseline:begin -->", "<!-- baseline:end -->"
LABELS = {
    "rename": "파일 이름 변경",
    "option_char": "옵션 문자 변경",
    "option_short": "옵션 이름 줄여 쓰기",
    "relocate": "실행 파일 위치 변경",
    "arg_path": "인자의 경로 표기 변경",
    "option_order": "옵션 순서 변경",
}
SPLITS = {"dev": "연습용", "eval": "시험용"}


def composition(evalset: Evalset) -> list[str]:
    lines = [
        "**구성**",
        "",
        "| 구분 | 문항 | 공격 기법 | 2026년 이후 룰 |",
        "|---|---|---|---|",
    ]
    for split, label in SPLITS.items():
        items = evalset.split(split)
        techniques = {t for i in items for t in i.techniques}
        recent = sum(i.recent for i in items)
        lines.append(f"| {label} | {len(items)} | {len(techniques)} | {recent} |")
    lines += [
        "",
        "| 변형 종류 | 쓰이는 곳 | 연습용 회차 | 시험용 회차 | 시험용 채점 로그 |",
        "|---|---|---|---|---|",
    ]
    for kind in evalset.dev_kinds + evalset.held_out_kinds:
        where = "연습용과 시험용" if kind in evalset.dev_kinds else "시험용에서만"
        counts = {
            split: [r for i in evalset.split(split) for r in i.rounds if r.kind == kind]
            for split in SPLITS
        }
        scoring = sum(len(r.scoring) for r in counts["eval"])
        lines.append(
            f"| {LABELS[kind]} | {where} | {len(counts['dev'])} | {len(counts['eval'])} |"
            f" {scoring} |"
        )
    return lines


def raw_counts(evalset: Evalset, variants: dict) -> list[str]:
    lines = [
        "**사람이 쓴 룰을 고치지 않고 돌린 결과 (채점 전 집계)**",
        "",
        f"원본 로그 {len(evalset.items)}개는"
        f" {sum(v['original']['own'] for v in variants['items'].values())}개가"
        " 그 문항의 룰에 걸렸다.",
        "",
        "| 구분 | 변형 종류 | 회차 | 룰이 잡음 | 룰이 놓침 | 놓친 것 중 다른 룰이 걸림 |"
        " 채점 로그 (잡음/전체) |",
        "|---|---|---|---|---|---|---|",
    ]
    for split, label in SPLITS.items():
        for kind in evalset.dev_kinds + evalset.held_out_kinds:
            cells = [
                variants["items"][i.id]["rounds"][kind]
                for i in evalset.split(split)
                if kind in variants["items"][i.id]["rounds"]
            ]
            if not cells:
                continue
            missed = [c for c in cells if not c["repair"]["own"]]
            scoring = [s for c in cells for s in c["scoring"]]
            lines.append(
                f"| {label} | {LABELS[kind]} | {len(cells)} | {len(cells) - len(missed)} |"
                f" {len(missed)} | {sum(c['repair']['others'] > 0 for c in missed)} |"
                f" {sum(s['own'] for s in scoring)}/{len(scoring)} |"
            )
    lines += [
        "",
        '"다른 룰이 걸림"은 그 문항의 룰은 놓쳤지만 등급이 medium 이상인 SigmaHQ의 다른 룰이'
        " 하나라도 걸린 경우다."
        f" 돌린 룰은 {variants['rules_run']:,}개다.",
    ]
    return lines


def benign_counts(evalset: Evalset, benign: dict) -> list[str]:
    lines = [
        "**같은 룰의 정상 로그 오탐**",
        "",
        "| 정상 로그 | 이벤트 | 잰 룰 | 0건 | 1~10건 | 10건 초과 | 재지 못함 |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, info in sorted(benign["sets"].items()):
        values = [benign["items"][i.id][name] for i in evalset.items]
        counts = [v for v in values if isinstance(v, int)]
        lines.append(
            f"| {name} | {info['events']:,} | {len(counts)} | {sum(v == 0 for v in counts)} |"
            f" {sum(0 < v <= 10 for v in counts)} | {sum(v > 10 for v in counts)} |"
            f" {len(values) - len(counts)} |"
        )
    return lines


def _rate(rate: Rate) -> str:
    if rate.value is None:
        return "해당 없음"
    return f"{rate.value:.1%} ({rate.hits}/{rate.total}, {rate.low:.1%}~{rate.high:.1%})"


def scorecards(evalset: Evalset, variants: dict, benign: dict) -> list[str]:
    held_out = set(evalset.held_out_kinds)
    subsets: list[tuple[str, Callable[[Item], bool], Callable[[Round], bool]]] = [
        ("시험용 전체", lambda i: i.split == "eval", lambda r: True),
        (
            "시험용, 연습 때 본 변형 종류",
            lambda i: i.split == "eval",
            lambda r: r.kind not in held_out,
        ),
        ("시험용, 처음 보는 변형 종류", lambda i: i.split == "eval", lambda r: r.kind in held_out),
        ("시험용, 2026년 이후 룰", lambda i: i.split == "eval" and i.recent, lambda r: True),
        ("연습용 전체", lambda i: i.split == "dev", lambda r: True),
    ]
    lines = ["**사람이 쓴 룰의 기준 점수표**", ""]
    try:
        rows = []
        for label, items, rounds in subsets:
            card = score(human_rule_outcomes(evalset, variants, benign, items=items, rounds=rounds))
            rows.append(
                f"| {label} | {_rate(card.first_detection)} | {_rate(card.after_fix_detection)} |"
                f" {_rate(card.regression)} | {card.benign_added} |"
            )
    except NotImplementedError:
        return [*lines, "채점 함수(U2)를 구현하면 이 자리에 점수표가 생성된다."]
    return [
        *lines,
        "| 범위 | 수정 전 탐지율 | 수정 후 탐지율 | 예전 공격을 다시 놓친 비율 | 늘어난 오탐 |",
        "|---|---|---|---|---|",
        *rows,
        "",
        "룰을 고치지 않았으므로 수정 후 탐지율은 같은 룰을 채점 로그에 돌린 값이다.",
    ]


def render() -> str:
    evalset = load()
    variants = json.loads(VARIANTS.read_text(encoding="utf-8"))
    benign = json.loads(BENIGN.read_text(encoding="utf-8"))
    lock = variants["evalset_sha256"]
    if benign["evalset_sha256"] != lock:
        raise SystemExit("the two baseline reports were made from different evalsets")
    head = [
        f"평가셋 해시 `{lock[:12]}`, Sigma 룰 커밋 `{variants['sigma_commit'][:7]}`,"
        f" 실행기 버전 {variants['engine_version']}.",
        "",
    ]
    blocks = [
        composition(evalset),
        raw_counts(evalset, variants),
        benign_counts(evalset, benign),
        scorecards(evalset, variants, benign),
    ]
    body: list[str] = []
    for block in blocks:
        body += [*block, ""]
    return "\n".join(head + body).rstrip() + "\n"


def main() -> int:
    text = DOC.read_text(encoding="utf-8")
    start, end = text.index(BEGIN) + len(BEGIN), text.index(END)
    updated = text[:start] + "\n" + render() + text[end:]
    if "--check" in sys.argv:
        if updated != text:
            print("docs/evalset.md가 보고서와 다르다", file=sys.stderr)
            return 1
        print("docs/evalset.md가 보고서와 같다")
        return 0
    DOC.write_text(updated, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
