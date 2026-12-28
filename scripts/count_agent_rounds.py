"""에이전트의 놓친 회차가 어떻게 흘러갔는지 센다.

    uv run python scripts/count_agent_rounds.py

`reports/runs/`의 에이전트 보고서를 읽는다. 모델 서버도 로그도 필요 없다. `docs/agent.md`의
결과 절에 적은 회차별 수는 이 출력에서 옮긴 것이다.
"""

import json
from collections import Counter

from sigma_repair_agent.evalset.model import ROOT

RUNS = ROOT / "reports" / "runs"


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


def main() -> int:
    for path in sorted(RUNS.glob("*.dev.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        if "agent" not in report:
            continue
        print(f"--- {path.name}")
        print("\n".join(describe(report)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
