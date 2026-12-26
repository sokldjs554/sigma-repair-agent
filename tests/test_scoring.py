"""U2(채점 함수)가 지켜야 할 성질.

무엇을 분자와 분모로 삼을지는 정하지 않는다. 어떻게 정하든 어겨서는 안 되는 것만 적었다.
`score`를 구현하기 전에는 xfail로 표시된다.
"""

import dataclasses
import random
from collections.abc import Sequence

import pytest

from sigma_repair_agent.scoring import ItemOutcome, Rate, RoundOutcome, Scorecard, score


def scored(outcomes: Sequence[ItemOutcome]) -> Scorecard:
    try:
        return score(outcomes)
    except NotImplementedError:
        pytest.xfail("U2는 사용자 과제이고 아직 구현 전이다")


def round_(
    *,
    first_hit: bool = True,
    adopted: bool = False,
    scoring: tuple[bool, ...] = (True, True),
    earlier: int = 1,
    lost: int = 0,
    benign: int = 0,
    kind: str = "rename",
) -> RoundOutcome:
    return RoundOutcome(kind, first_hit, adopted, scoring, earlier, lost, benign)


def item(name: str, *rounds: RoundOutcome, benign_before: int = 0) -> ItemOutcome:
    return ItemOutcome(name, benign_before, rounds)


PERFECT = [item(f"p{i}", round_(), round_(earlier=2, kind="option_char")) for i in range(20)]
NOTHING = [
    item(
        f"n{i}",
        round_(first_hit=False, scoring=(False, False)),
        round_(first_hit=False, scoring=(False,)),
    )
    for i in range(20)
]


def random_outcomes(seed: int, size: int = 30) -> list[ItemOutcome]:
    rng = random.Random(seed)
    made = []
    for i in range(size):
        rounds = []
        for position in range(rng.randint(1, 4)):
            first = rng.random() < 0.7
            adopted = (not first) and rng.random() < 0.5
            earlier = position + 1
            rounds.append(
                round_(
                    first_hit=first,
                    adopted=adopted,
                    scoring=tuple(rng.random() < 0.6 for _ in range(rng.randint(0, 2))),
                    earlier=earlier,
                    lost=rng.randint(0, earlier) if adopted else 0,
                    benign=rng.choice([0, 0, 0, 3, 40]) if adopted else 0,
                )
            )
        made.append(item(f"r{i}", *rounds))
    return made


def rates(card: Scorecard) -> list[Rate]:
    return [card.first_detection, card.after_fix_detection, card.regression]


def test_perfect_results_get_full_marks() -> None:
    card = scored(PERFECT)
    assert card.first_detection.value == 1
    assert card.after_fix_detection.value == 1
    assert card.regression.hits == 0
    assert card.benign_added == 0


def test_nothing_detected_scores_zero() -> None:
    card = scored(NOTHING)
    assert card.first_detection.value == 0
    assert card.after_fix_detection.value == 0


def test_a_rule_that_catches_everything_by_being_broad_pays_for_it() -> None:
    broad = [
        item(f"b{i}", round_(first_hit=False, adopted=True, benign=5000), benign_before=0)
        for i in range(20)
    ]
    card = scored(broad)
    assert card.after_fix_detection.value == 1  # 탐지 쪽에서는 만점이다
    assert card.benign_added > 0  # 그 대가가 점수표에 드러난다
    assert scored(PERFECT).benign_added == 0


def test_losing_an_earlier_attack_shows_up() -> None:
    lossy = [item("x", round_(first_hit=False, adopted=True, earlier=3, lost=2))]
    assert scored(lossy).regression.hits > 0
    assert scored(PERFECT).regression.hits == 0


@pytest.mark.parametrize("seed", range(20))
def test_rates_and_intervals_are_well_formed(seed: int) -> None:
    for rate in rates(scored(random_outcomes(seed))):
        assert 0 <= rate.hits <= rate.total
        assert 0 <= rate.low <= rate.high <= 1
        if rate.value is not None:
            assert rate.low <= rate.value <= rate.high


@pytest.mark.parametrize("seed", range(5))
def test_order_of_items_does_not_matter(seed: int) -> None:
    outcomes = random_outcomes(seed)
    shuffled = outcomes[:]
    random.Random(seed).shuffle(shuffled)
    assert scored(outcomes) == scored(shuffled)


@pytest.mark.parametrize("seed", range(10))
def test_catching_more_never_lowers_a_detection_rate(seed: int) -> None:
    outcomes = random_outcomes(seed)
    before = scored(outcomes)
    for index, outcome in enumerate(outcomes):
        for position, rnd in enumerate(outcome.rounds):
            better = dataclasses.replace(
                rnd, first_hit=True, scoring_hits=tuple(True for _ in rnd.scoring_hits)
            )
            if better == rnd:
                continue
            rounds = outcome.rounds[:position] + (better,) + outcome.rounds[position + 1 :]
            changed = (
                outcomes[:index]
                + [dataclasses.replace(outcome, rounds=rounds)]
                + outcomes[index + 1 :]
            )
            after = scored(changed)
            for old, new in (
                (before.first_detection, after.first_detection),
                (before.after_fix_detection, after.after_fix_detection),
            ):
                if old.value is not None and new.value is not None:
                    assert new.value >= old.value


def test_more_data_narrows_the_interval() -> None:
    mixed = [item("a", round_()), item("b", round_(first_hit=False, scoring=(False, False)))]
    small = scored(mixed * 5).first_detection
    large = scored(mixed * 50).first_detection
    assert small.value == large.value == 0.5
    assert (large.high - large.low) < (small.high - small.low)


def test_empty_and_unscorable_input_does_not_crash() -> None:
    for outcomes in ([], [item("only", round_(scoring=()))]):
        for rate in rates(scored(outcomes)):
            assert 0 <= rate.low <= rate.high <= 1
