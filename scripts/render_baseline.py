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
RECORDINGS = ROOT / "reports" / "baseline-recordings.json"
BEGIN, END = "<!-- baseline:begin -->", "<!-- baseline:end -->"
LABELS = {
    "rename": "파일 이름 변경",
    "option_char": "옵션 문자 변경",
    "option_short": "옵션 이름 줄여 쓰기",
    "relocate": "실행 파일 위치 변경",
    "arg_path": "인자의 경로 표기 변경",
    "option_order": "옵션 순서 변경",
    "quote_insert": "따옴표 끼워 넣기",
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
        "| 변형 종류 | 연습용 회차 | 시험용 회차 | 시험용 채점 로그 |",
        "|---|---|---|---|",
    ]
    for kind in evalset.kinds:
        counts = {
            split: [r for i in evalset.split(split) for r in i.rounds if r.kind == kind]
            for split in SPLITS
        }
        scoring = sum(len(r.scoring) for r in counts["eval"])
        lines.append(
            f"| {LABELS[kind]} | {len(counts['dev'])} | {len(counts['eval'])} | {scoring} |"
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
        for kind in evalset.kinds:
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


def recording_counts(evalset: Evalset, recordings: dict) -> list[str]:
    info = recordings["recordings"]
    lines = [
        "**같은 룰이 다른 사람의 공격 녹화에서 걸린 곳 (회귀 확인의 대상)**",
        "",
        f"녹화 {info['listed']:,}개({info['bytes'] / 1e9:.1f}GB)에서 프로세스 생성 이벤트"
        f" {info['process_events']:,}건을 읽었다. 읽지 못한 녹화는 {len(info['unreadable'])}개,"
        f" 프로세스 생성 이벤트가 없는 녹화는 {info['without_process_events']}개다."
        f" attack_data 커밋 `{recordings['attack_data_commit'][:7]}`.",
        "",
        "| 구분 | 녹화의 범위 | 룰이 걸린 녹화가 있는 문항 | 문항과 녹화의 쌍 | 걸린 이벤트 |",
        "|---|---|---|---|---|",
    ]
    scopes = (
        ("세부 기법까지 같은 녹화", {"same"}),
        ("상위 기법이 같은 녹화까지", {"same", "parent"}),
        ("모든 녹화", {"same", "parent", "other"}),
    )
    for split, label in SPLITS.items():
        total = len(evalset.split(split))
        for scope, levels in scopes:
            rows = [
                (item.id, row)
                for item in evalset.split(split)
                for row in recordings["items"][item.id]
                if row["closeness"] in levels
            ]
            lines.append(
                f"| {label} | {scope} | {len({i for i, _ in rows})}/{total} | {len(rows):,} |"
                f" {sum(row['events'] for _, row in rows):,} |"
            )
    lines += [
        "",
        "시험용 문항의 룰이 걸린 녹화는 연습용에서 쓰지 않는다."
        f" 그래서 연습용에서 뺀 쌍이 {recordings['withheld_from_dev']}개다.",
    ]
    return lines


def _rate(rate: Rate) -> str:
    if rate.value is None:
        return "해당 없음"
    return f"{rate.value:.1%} ({rate.hits}/{rate.total}, {rate.low:.1%}~{rate.high:.1%})"


def scorecards(evalset: Evalset, variants: dict, benign: dict) -> list[str]:
    def only(kind: str) -> Callable[[Round], bool]:
        return lambda r: r.kind == kind

    subsets: list[tuple[str, Callable[[Item], bool], Callable[[Round], bool]]] = [
        ("시험용 전체", lambda i: i.split == "eval", lambda r: True),
        *((f"시험용, {LABELS[k]}", lambda i: i.split == "eval", only(k)) for k in evalset.kinds),
        ("시험용, 2026년 이후 룰", lambda i: i.split == "eval" and i.recent, lambda r: True),
        ("연습용 전체", lambda i: i.split == "dev", lambda r: True),
    ]
    lines = ["**사람이 쓴 룰의 기준 점수표**", ""]
    try:
        rows = []
        notes = []
        for label, items, rounds in subsets:
            card = score(human_rule_outcomes(evalset, variants, benign, items=items, rounds=rounds))
            if card.notes:
                notes.append(f"- {label}: {'. '.join(card.notes)}.")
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
        "룰을 고치지 않았으므로 수정 후 탐지율은 같은 룰을 채점 로그에 돌린 값이다."
        " 괄호 안은 (센 것/전체, 95% 구간)이다.",
        "",
        "채점 함수가 남긴 참고:",
        "",
        *notes,
    ]


def render() -> str:
    evalset = load()
    variants = json.loads(VARIANTS.read_text(encoding="utf-8"))
    benign = json.loads(BENIGN.read_text(encoding="utf-8"))
    recordings = json.loads(RECORDINGS.read_text(encoding="utf-8"))
    lock = variants["evalset_sha256"]
    if {benign["evalset_sha256"], recordings["evalset_sha256"]} != {lock}:
        raise SystemExit("the baseline reports were made from different evalsets")
    head = [
        f"평가셋 해시 `{lock[:12]}`, Sigma 룰 커밋 `{variants['sigma_commit'][:7]}`,"
        f" 실행기 버전 {variants['engine_version']}.",
        "",
    ]
    blocks = [
        composition(evalset),
        raw_counts(evalset, variants),
        benign_counts(evalset, benign),
        recording_counts(evalset, recordings),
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
