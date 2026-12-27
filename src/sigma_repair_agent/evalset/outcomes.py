"""사람이 쓴 룰을 고치지 않고 돌린 결과를 채점 함수의 입력으로 옮긴다."""

from collections.abc import Callable, Mapping
from typing import Any

from sigma_repair_agent.evalset.model import Evalset, Item, Round
from sigma_repair_agent.scoring import ItemOutcome, RoundOutcome


def human_rule_outcomes(
    evalset: Evalset,
    variants: Mapping[str, Any],
    benign: Mapping[str, Any],
    *,
    items: Callable[[Item], bool] = lambda item: True,
    rounds: Callable[[Round], bool] = lambda rnd: True,
) -> list[ItemOutcome]:
    """룰이 한 번도 바뀌지 않으므로 채택도, 예전 공격을 놓치는 일도, 오탐이 느는 일도 없다.

    `items`와 `rounds`로 일부만 골라 낼 수 있다(시험용만, 한 종류의 변형만).
    """
    out = []
    for item in evalset.items:
        if not items(item):
            continue
        measured = variants["items"][item.id]
        counts = [v for v in benign["items"][item.id].values() if isinstance(v, int)]
        benign_hits = sum(counts)
        caught = 1 if measured["original"]["own"] else 0
        made = []
        for rnd in item.rounds:
            cell = measured["rounds"][rnd.kind]
            if rounds(rnd):
                made.append(
                    RoundOutcome(
                        kind=rnd.kind,
                        first_hit=cell["repair"]["own"],
                        adopted=False,
                        scoring_hits=tuple(c["own"] for c in cell["scoring"]),
                        earlier_total=caught,
                        earlier_lost=0,
                        benign_hits=benign_hits,
                    )
                )
            caught += 1 if cell["repair"]["own"] else 0
        out.append(ItemOutcome(item.id, benign_hits, tuple(made)))
    return out


def outcomes_of_run(
    report: Mapping[str, Any],
    *,
    rounds: Callable[[Mapping[str, Any]], bool] = lambda rnd: True,
) -> list[ItemOutcome]:
    """`scripts/run_method.py`가 쓴 결과를 채점 함수의 입력으로 옮긴다."""
    return [
        ItemOutcome(
            item_id,
            item["benign_hits_before"],
            tuple(
                RoundOutcome(
                    kind=rnd["kind"],
                    first_hit=rnd["first_hit"],
                    adopted=rnd["adopted"],
                    scoring_hits=tuple(rnd["scoring_hits"]),
                    earlier_total=rnd["earlier_total"],
                    earlier_lost=rnd["earlier_lost"],
                    benign_hits=rnd["benign_hits"],
                )
                for rnd in item["rounds"]
                if rounds(rnd)
            ),
        )
        for item_id, item in sorted(report["items"].items())
    ]
