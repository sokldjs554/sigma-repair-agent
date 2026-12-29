"""에이전트의 놓친 회차가 어떻게 흘러갔는지 센다.

    uv run python scripts/count_agent_rounds.py

`reports/runs/`의 에이전트 보고서를 읽는다. 모델 서버도 로그도 필요 없다. `docs/agent.md`의
결과 절에 적은 회차별 수는 이 출력에서 옮긴 것이다.
"""

import itertools
import json
from collections import Counter

from stored_runs import counted_reports

from sigma_repair_agent.evalset.model import ROOT

RUNS = ROOT / "reports" / "runs"
ANSWERS = ROOT / "reports" / "llm"


def describe(report: dict) -> list[str]:  # type: ignore[type-arg]
    missed = [
        rnd for item in report["items"].values() for rnd in item["rounds"] if not rnd["first_hit"]
    ]
    adopted_at: Counter[int] = Counter()
    repeated = unrunnable = same_as_given = never_ran = 0
    proposals = 0
    again = changed = (
        0  # 앞에서 낸 것과 같은 룰을 또 낸 답의 수, 그 바로 다음 답에서 룰이 달라진 수
    )
    for rnd in missed:
        attempts = rnd["attempts"]
        proposals += len(attempts)
        rules = [a["rule_sha256"] for a in attempts]
        for index in range(len(rules) - 1):
            if rules[index] and rules[index] in rules[:index]:
                again += 1
                changed += rules[index + 1] != rules[index]
        if rnd["adopted"]:
            adopted_at[len(attempts)] += 1
            continue
        seen = [a["rule_sha256"] for a in attempts if a["verdict"]]
        repeated += len(seen) != len(set(seen))
        unrunnable += any("실행할 수 없다" in (a["reason"] or "") for a in attempts)
        same_as_given += any("지금의 룰과 같다" in p for a in attempts for p in a["problems"])
        never_ran += not seen
    fixed = sum(
        rnd["adopted"] and bool(rnd["scoring_hits"]) and all(rnd["scoring_hits"]) for rnd in missed
    )
    total = sum(adopted_at.values())
    by_kind: Counter[str] = Counter(rnd["kind"] for rnd in missed)
    fixed_by_kind: Counter[str] = Counter(
        rnd["kind"]
        for rnd in missed
        if rnd["adopted"] and bool(rnd["scoring_hits"]) and all(rnd["scoring_hits"])
    )
    kinds = ", ".join(f"{kind} {fixed_by_kind[kind]}/{by_kind[kind]}" for kind in sorted(by_kind))
    lines = [
        f"놓친 회차 {len(missed)}개, 받은 수정안 {proposals}개",
        f"채택 {total}개 (채점 로그까지 전부 잡은 것 {fixed}개)",
        f"  종류별로 전부 잡은 것 / 놓친 회차: {kinds}",
    ]
    lines += [f"  {n}번째 수정안에서 채택: {count}개" for n, count in sorted(adopted_at.items())]
    lines += [
        f"채택되지 않은 회차 {len(missed) - total}개 가운데 (겹쳐 셀 수 있다)",
        f"  이미 돌려 본 것과 같은 룰을 또 낸 회차: {repeated}개",
        f"  실행기가 읽지 못하는 룰을 낸 적이 있는 회차: {unrunnable}개",
        f"  받은 룰과 같은 룰을 낸 적이 있는 회차: {same_as_given}개",
        f"  한 번도 실행하지 못한 회차: {never_ran}개",
        f"같은 룰을 또 낸 답 {again}개 가운데, 바로 다음 답에서 룰이 달라진 것 {changed}개",
    ]
    return lines


def copied(report: dict) -> Counter[str]:  # type: ignore[type-arg]
    """기준 2판에서, 외운 값이 있던 수정안 바로 다음에 어떤 답이 왔는가."""

    def has(attempt: dict) -> bool:  # type: ignore[type-arg]
        return any("옮겨 적은 값이다" in reason for reason in attempt.get("reasons", []))

    count: Counter[str] = Counter()
    for item in report["items"].values():
        for rnd in item["rounds"]:
            good = bool(rnd["scoring_hits"]) and all(rnd["scoring_hits"])
            for now, after in itertools.pairwise(rnd["attempts"]):
                if not has(now):
                    continue
                count["외운 값이 있던 수정안 뒤에 다시 물은 것"] += 1
                if has(after):
                    count["  다음 답에도 외운 값이 있음"] += 1
                elif after["verdict"] == "adopt":
                    how = "잡음" if good else "놓침"
                    count[f"  다음 답이 채택되고 채점 로그를 {how}"] += 1
                elif after["verdict"] is None:
                    count["  다음 답이 실행 전 검사에서 걸림"] += 1
                else:
                    count["  다음 답은 외운 값이 없지만 다른 이유로 채택되지 않음"] += 1
                count["  (그중 다음 답이 같은 룰)"] += now["rule_sha256"] == after["rule_sha256"]
    return count


def lookups(report: dict, answers: list[dict]) -> list[str]:  # type: ignore[type-arg]
    """조회 도구를 준 실행에서, 모델이 요청한 조회와 실제로 실행된 조회."""
    logs = [
        e for item in report["items"].values() for r in item["rounds"] for e in r.get("log", [])
    ]
    done = Counter(e["tool"] for e in logs if e["step"] == "lookup")
    failed = sum(e["step"] == "lookup" and not e["ok"] for e in logs)
    asked: Counter[str] = Counter()
    benign = 0
    for answer in answers:
        for name, arguments in answer.get("tool_calls") or []:
            asked[name] += 1
            if name != "test_detection":  # 이 도구는 모든 로그 묶음에 돌리므로 묶음을 고르지 않는다
                benign += json.loads(arguments).get("logset") in report["benign_sets"]
    tools = ", ".join(f"{name} {done[name]}/{asked[name]}" for name in sorted(asked))
    return [
        f"조회: 요청 {sum(asked.values())}번, 실행 {sum(done.values())}번(실패 {failed}번)",
        f"  도구별 실행/요청: {tools}",
        f"  정상 로그를 고른 요청: {benign}번",
    ]


def main() -> int:
    totals: dict[str, Counter[str]] = {}
    for path in counted_reports():
        report = json.loads(path.read_text(encoding="utf-8"))
        if "agent" not in report:
            continue
        print(f"--- {path.name}")
        print("\n".join(describe(report)))
        if report.get("criteria", 1) != 1:
            totals.setdefault(report["method"], Counter()).update(copied(report))
        if report["agent"]["lookups"]:
            stored = (ANSWERS / f"{path.stem}.jsonl").read_text(encoding="utf-8")
            print("\n".join(lookups(report, [json.loads(line) for line in stored.splitlines()])))
    for method, total in totals.items():
        print(f"--- {method}, 기준 2판의 모든 조건을 합쳐서")
        print(
            "\n".join(f"{name}: {number}번" for name, number in sorted(total.items(), reverse=True))
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
