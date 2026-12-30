"""수정 방식들을 돌린 결과(`reports/runs/`)를 `docs/repair.md`의 표로 옮긴다.

uv run python scripts/render_runs.py           # 문서를 고쳐 쓴다
uv run python scripts/render_runs.py --check   # 문서가 결과와 같은지만 본다
"""

import json
import sys
from collections import Counter

from render_baseline import BENIGN, LABELS, SPLITS, VARIANTS, _rate
from stored_runs import ONE_CHANGED

from sigma_repair_agent.evalset.model import ROOT, load
from sigma_repair_agent.evalset.outcomes import human_rule_outcomes, outcomes_of_run
from sigma_repair_agent.knowledge.store import note_docs
from sigma_repair_agent.repair.prompt import CURRENT_PROMPT
from sigma_repair_agent.scoring import score

RUNS = ROOT / "reports" / "runs"
DOC = ROOT / "docs" / "repair.md"
BEGIN, END = "<!-- runs:begin -->", "<!-- runs:end -->"
METHODS = {
    "rule_based": "규칙 기반",
    "plain_rag": "일반 RAG",
    "agent": "에이전트",
    "retry_blind": "결과를 알려 주지 않고 다시 묻기",
}
# 에이전트의 설정을 바꾼 실행은 방식 이름 뒤에 붙은 말로 구분한다.
SUFFIXES = {
    "outcome": "부분별 결과 없이",
    "lookups": "조회 도구를 줌",
    "nohistory": "앞 회차의 진단 없이",
    "nosearch": "찾아온 자료 없이",
}


def method_label(method: str) -> str:
    for base, label in METHODS.items():
        if method == base:
            return label
        if method.startswith(base + "_") and base in ("agent", "retry_blind"):
            extra = []
            for part in method[len(base) + 1 :].split("_"):
                number = part[1:] if part[:1] in ("n", "f", "t") and part[1:].isdigit() else ""
                if number and part[0] == "f":
                    extra.append(f"돌려주는 글 {number}판")
                elif number and part[0] == "t":
                    extra.append(f"답 하나에 {number}번까지만 실행")
                else:
                    extra.append(f"수정안 {number}번까지" if number else SUFFIXES[part])
            return f"{label}, {', '.join(extra)}"
    raise KeyError(method)


CRITERIA_LABELS = {1: "", 2: ", 외운 값 보류", 3: ", 외운 값 보류 3판", 4: ", 기준 4판"}
STEPS = {"exact": "놓친 이벤트를 그대로 더함", **{k: f"{v} 규칙" for k, v in LABELS.items()}}


def _load(split: str) -> dict[tuple[str, tuple[str, ...]], dict]:
    """(방식 이름, 숨긴 종류) → 실행 결과. 방식 이름에는 모델이 들어간다."""
    runs = {}
    for path in sorted(RUNS.glob(f"*.{split}.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        label = method_label(report["method"])
        if "model" in report:
            version = report.get("prompt_version", CURRENT_PROMPT)
            if version != CURRENT_PROMPT:
                label += f", 지시문 {version}판"
            label += f" ({report['model']['name']})"
        label += CRITERIA_LABELS[report.get("criteria", 1)]
        runs[(label, tuple(report["withheld"]))] = report
    return runs


def _ending(rnd: dict) -> str:
    """처음에 놓친 회차가 어떻게 끝났는지."""
    if rnd["adopted"]:
        caught = bool(rnd["scoring_hits"]) and all(rnd["scoring_hits"])
        return "채택, 채점 로그를 전부 잡음" if caught else "채택, 채점 로그는 놓침"
    if not rnd["attempts"]:
        return "수정안을 내지 못함"
    last = rnd["attempts"][-1]
    if last["problems"]:
        wrong_shape = last["problems"][0].startswith("출력이 정해진 형식이 아니다")
        return "답이 정해진 형식이 아님" if wrong_shape else "실행 전 검사에서 걸림"
    if last["verdict"] == "reject":
        return "기각"
    if any("더는 가리지 않는다" in reason for reason in last.get("reasons", [])):
        return "보류 (조건을 잃음)"
    copied = any("옮겨 적은 값" in reason for reason in last.get("reasons", []))
    return "보류 (외운 값)" if copied else "보류 (오탐이 늘어남)"


ENDINGS = (
    "채택, 채점 로그를 전부 잡음",
    "채택, 채점 로그는 놓침",
    "보류 (오탐이 늘어남)",
    "보류 (외운 값)",
    "보류 (조건을 잃음)",
    "기각",
    "실행 전 검사에서 걸림",
    "답이 정해진 형식이 아님",
    "수정안을 내지 못함",
)


def endings(split: str, runs: dict) -> list[str]:
    lines = [
        f"**{SPLITS[split]}, 처음에 놓친 회차가 어떻게 끝났는가 (모든 종류를 알려 준 실행)**",
        "",
        "| 방식 | 놓친 회차 | " + " | ".join(ENDINGS) + " |",
        "|---|---|" + "---|" * len(ENDINGS),
    ]
    for (method, withheld), report in runs.items():
        if withheld:
            continue
        count: Counter[str] = Counter(
            _ending(rnd)
            for item in report["items"].values()
            for rnd in item["rounds"]
            if not rnd["first_hit"]
        )
        cells = " | ".join(str(count[name]) for name in ENDINGS)
        lines.append(f"| {method} | {sum(count.values())} | {cells} |")
    return lines


def conditions(split: str, runs: dict) -> list[str]:
    """조건마다, 처음에 놓친 회차 가운데 채택되고 채점 로그까지 전부 잡은 회차."""
    kinds = sorted({withheld for _, withheld in runs if withheld})
    if not kinds:
        return []
    names = ["숨긴 것 없음"] + [f"숨김: {LABELS[k[0]]}" for k in kinds]
    lines = [
        f"**{SPLITS[split]}, 조건마다: 채점 로그까지 전부 잡은 회차 / 처음에 놓친 회차**",
        "",
        "| 방식 | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for method in dict.fromkeys(method for method, _ in runs):
        cells = []
        for withheld in [(), *kinds]:
            report = runs.get((method, withheld))
            if report is None:
                cells.append("돌리지 않았다")
                continue
            missed = [
                rnd
                for item in report["items"].values()
                for rnd in item["rounds"]
                if not rnd["first_hit"]
            ]
            fixed = sum(_ending(rnd) == ENDINGS[0] for rnd in missed)
            cells.append(f"{fixed}/{len(missed)}")
        lines.append(f"| {method} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "분모가 방식마다 다른 것은, 앞 회차에서 채택된 수정이 다르면 뒤 회차를 처음에 놓치는지도 "
        "달라지기 때문이다. 종류를 숨기면 그 종류의 지식(규칙, 수정 노트)을 그 방식에 주지 않는다.",
    ]
    return lines


def _tally(reports: list[dict]) -> tuple[int, int, int, int]:
    """처음에 놓친 회차, 채점 로그까지 잡은 회차, 채택됐지만 놓친 회차, 받은 수정안의 수."""
    missed = [
        rnd
        for report in reports
        for item in report["items"].values()
        for rnd in item["rounds"]
        if not rnd["first_hit"]
    ]
    ends = Counter(_ending(rnd) for rnd in missed)
    asked = sum(len(rnd["attempts"]) for rnd in missed)
    return len(missed), ends[ENDINGS[0]], ends[ENDINGS[1]], asked


def retries(split: str, changed: dict[tuple[str, str, tuple[str, ...]], dict]) -> list[str]:
    """다시 묻는 횟수의 상한을 0~3번으로 바꿔 돌린 결과. 다섯 조건을 더한다."""
    models = sorted({model for model, _, _ in changed})
    lines: list[str] = []
    for model in models:
        names = {
            0: ("agent_n1",),
            1: ("agent_n2", "retry_blind_n2"),
            2: ("agent_n3", "retry_blind_n3"),
            3: ("agent", "retry_blind"),
        }
        kinds = sorted({k for m, method, k in changed if m == model and method == "agent"})
        if not all((model, n, k) in changed for row in names.values() for n in row for k in kinds):
            continue
        lines += [
            f"**{SPLITS[split]}, 다시 묻는 횟수를 바꿨을 때 ({model}, 기준 2판, "
            f"조건 {len(kinds)}개의 합)**",
            "",
            "| 다시 묻기 | 결과를 알려 줌: 채점 로그까지 잡음 | 채택, 채점 로그는 놓침"
            " | 받은 수정안 | 알려 주지 않음: 채점 로그까지 잡음"
            " | 채택, 채점 로그는 놓침 | 받은 수정안 |",
            "|---|---|---|---|---|---|---|",
        ]
        for again, row in names.items():
            cells = []
            for method in row:
                total, good, bad, asked = _tally([changed[(model, method, k)] for k in kinds])
                cells.append(f"{good}/{total} | {bad} | {asked}")
            if len(cells) == 1:
                cells *= 2  # 한 번만 물으면 두 방식이 같다
            lines.append(f"| {again}번까지 | " + " | ".join(cells) + " |")
        lines += [
            "",
            "'결과를 알려 줌'이 에이전트다. 첫 답은 두 방식이 같다. 다섯 조건은 같은 문항을 다르게 "
            "돌린 것이라 서로 독립이 아니다. 그래서 합계에 구간을 붙이지 않는다.",
            "",
        ]
    return lines[:-1]


def switched_off(split: str, changed: dict[tuple[str, str, tuple[str, ...]], dict]) -> list[str]:
    """에이전트에서 한 가지를 끈 실행을, 같은 조건의 켠 실행과 나란히 놓는다."""
    lines: list[str] = []
    names = {"agent_nosearch": "찾아온 자료", "agent_nohistory": "앞 회차의 진단"}
    for (model, method, kind), off in sorted(changed.items(), key=lambda x: (x[0][1], x[0][2])):
        on = changed.get((model, "agent", kind))
        if method not in names or on is None:
            continue
        cells = [names[method], LABELS[kind[0]] + " 숨김" if kind else "숨긴 것 없음"]
        for report in (on, off):
            total, good, bad, asked = _tally([report])
            cells.append(f"{good}/{total} | {bad} | {asked}")
        lines.append("| " + " | ".join(cells) + " |")
    if not lines:
        return []
    return [
        f"**{SPLITS[split]}, 에이전트에서 한 가지를 껐을 때 (기준 2판)**",
        "",
        "| 끈 것 | 조건 | 켬: 채점 로그까지 잡음 | 채택, 채점 로그는 놓침 | 받은 수정안"
        " | 끔: 채점 로그까지 잡음 | 채택, 채점 로그는 놓침 | 받은 수정안 |",
        "|---|---|---|---|---|---|---|---|",
        *lines,
    ]


def usage(split: str, runs: dict) -> list[str]:
    """LLM을 쓴 실행의 호출 수와 시간."""
    rows = [(k, r) for k, r in runs.items() if "llm" in r and not k[1]]
    if not rows:
        return []
    lines = [
        f"**{SPLITS[split]}, 모델 사용량 (모든 종류를 알려 준 실행)**",
        "",
        "| 방식 | 호출 | 걸린 시간 합계 | 호출당 평균 | 입력 토큰 | 출력 토큰 |",
        "|---|---|---|---|---|---|",
    ]
    for (method, _), report in rows:
        llm = report["llm"]
        mean = f"{llm['seconds'] / llm['calls']:.1f}초" if llm["calls"] else "해당 없음"
        lines.append(
            f"| {method} | {llm['calls']} | {llm['seconds']:.0f}초 | {mean} |"
            f" {llm['prompt_tokens']} | {llm['completion_tokens']} |"
        )
    return lines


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
            f"| {method} | {_rate(card.first_detection)} |"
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
    # 모델에 주는 자료 가운데 종류별 이름표가 붙은 것. 이 종류들은 숨기고 돌릴 수 있다.
    labelled = {kind for doc in note_docs() for kind in doc.kinds}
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
                if count and told.get("model") and kind in labelled:
                    note = "아직 돌리지 않았다"
                with_rule = _rate(score(outcomes_of_run(told, rounds=missed)).after_fix_detection)
                lines.append(
                    f"| {method} | {LABELS[kind]} | {count} |"
                    f" {with_rule if count else '해당 없음'} | {note} |"
                )
                continue
            # 앞 회차에서 채택된 수정이 다르면 뒤 회차에서 처음에 놓치는지도 달라진다. 그래서 두
            # 실행의 분모가 다를 수 있다. 맞추지 않고 각자의 분모를 그대로 보인다.
            cells = [
                _rate(score(outcomes_of_run(run, rounds=missed)).after_fix_detection)
                for run in (told, hidden)
            ]
            lines.append(f"| {method} | {LABELS[kind]} | {count} | {cells[0]} | {cells[1]} |")
    lines += [
        "",
        "'처음에 놓친 회차'는 모두 알려 준 실행에서 센 것이다. 앞 회차에서 채택된 수정이 다르면"
        " 뒤 회차를 처음에 놓치는지도 달라지므로, 알려 주지 않은 실행의 분모는 다를 수 있다.",
    ]
    return lines


def adopted(split: str, runs: dict) -> list[str]:
    lines = [
        f"**{SPLITS[split]}, 규칙 기반에서 무엇이 채택됐는가 (모든 종류를 알려 준 실행)**",
        "",
        "| 방식 | 채택된 수정 | 회차 | 그중 채점 로그를 전부 잡은 회차 |",
        "|---|---|---|---|",
    ]
    for (method, withheld), report in runs.items():
        if withheld or report["method"] != "rule_based":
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
            lines.append(f"| {method} | {label} | {count} | {good[label]} |")
    return lines


def render() -> str:
    evalset = load()
    variants = json.loads(VARIANTS.read_text(encoding="utf-8"))
    benign = json.loads(BENIGN.read_text(encoding="utf-8"))
    body: list[str] = []
    for split in SPLITS:
        every = _load(split)
        if not every:
            continue
        # 한 가지만 바꾼 실행은 전체 표에 넣지 않고 원인 분리 표에만 넣는다.
        runs = {k: r for k, r in every.items() if not ONE_CHANGED.search(r["method"])}
        # 원인 분리는 네 가지 횟수를 모두 돌린 기준 2판과 지금 지시문으로 돌린 실행으로만 한다.
        now = {
            (r["model"]["name"], r["method"], tuple(r["withheld"])): r
            for r in every.values()
            if "model" in r
            and r.get("criteria", 1) == 2
            and r.get("prompt_version", CURRENT_PROMPT) == CURRENT_PROMPT
        }
        locks = {r["evalset_sha256"] for r in runs.values()} | {variants["evalset_sha256"]}
        if len(locks) != 1:
            raise SystemExit("the runs and the baseline were made from different evalsets")
        for block in (
            summary(split, runs, evalset, variants, benign),
            rotation(split, runs, evalset),
            endings(split, runs),
            conditions(split, runs),
            retries(split, now),
            switched_off(split, now),
            adopted(split, runs),
            usage(split, runs),
        ):
            if block:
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
