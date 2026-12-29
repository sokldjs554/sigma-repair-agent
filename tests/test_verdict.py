"""U1(채택·보류·기각 기준)이 지켜야 할 성질.

구체적인 기준값은 정하지 않는다. 어떤 기준을 고르든 어겨서는 안 되는 것만 적었다.
"""

import dataclasses
from pathlib import Path

import pytest

from sigma_repair_agent import verdict as verdict_module
from sigma_repair_agent.sigma.runner import Status
from sigma_repair_agent.verdict import (
    AttackCheck,
    BenignCheck,
    Decision,
    Evidence,
    ValueCheck,
    Verdict,
    decide,
)

RANK = {Verdict.REJECT: 0, Verdict.HOLD: 1, Verdict.ADOPT: 2}


def attack(
    name: str = "target", *, hits: int = 3, status: Status = Status.OK, before: bool = False
) -> AttackCheck:
    return AttackCheck(name=name, status=status, hits=hits, detected_before=before)


def benign(
    name: str = "win10", *, hits: int = 0, status: Status = Status.OK, before: int | None = 0
) -> BenignCheck:
    return BenignCheck(name=name, status=status, hits=hits, events=100_000, hits_before=before)


CLEAN = Evidence(
    target=attack(),
    earlier_attacks=(attack("round-1", before=True), attack("round-2", before=True)),
    benign=(benign("win10"), benign("win2022")),
)


def test_clean_fix_is_adopted() -> None:
    # 놓친 공격을 잡고, 예전 공격도 전부 잡고, 정상 로그에서 한 건도 걸리지 않는다.
    assert decide(CLEAN).verdict is Verdict.ADOPT


def test_every_decision_explains_itself() -> None:
    for evidence in (CLEAN, dataclasses.replace(CLEAN, target=attack(hits=0))):
        decision = decide(evidence)
        assert decision.reasons and all(reason.strip() for reason in decision.reasons)


def test_fix_that_still_misses_the_attack_is_not_adopted() -> None:
    assert decide(dataclasses.replace(CLEAN, target=attack(hits=0))).verdict is not Verdict.ADOPT


def test_fix_that_breaks_an_earlier_detection_is_not_adopted() -> None:
    broken = (attack("round-1", before=True), attack("round-2", hits=0, before=True))
    assert decide(dataclasses.replace(CLEAN, earlier_attacks=broken)).verdict is not Verdict.ADOPT


@pytest.mark.parametrize("status", [Status.INVALID_RULE, Status.UNSUPPORTED])
def test_rule_that_cannot_run_is_rejected(status: Status) -> None:
    evidence = dataclasses.replace(CLEAN, target=attack(hits=0, status=status))
    assert decide(evidence).verdict is Verdict.REJECT


@pytest.mark.parametrize("status", [Status.UNVERIFIABLE, Status.ERROR])
def test_unverified_is_never_treated_as_passed(status: Status) -> None:
    # 검증하지 못한 것은 통과가 아니다.
    for evidence in (
        dataclasses.replace(CLEAN, target=attack(hits=0, status=status)),
        dataclasses.replace(CLEAN, benign=(benign(status=status),)),
        dataclasses.replace(
            CLEAN, earlier_attacks=(attack("round-1", hits=0, status=status, before=True),)
        ),
    ):
        assert decide(evidence).verdict is not Verdict.ADOPT


def test_no_benign_logs_means_false_positives_were_not_measured() -> None:
    assert decide(dataclasses.replace(CLEAN, benign=())).verdict is not Verdict.ADOPT


def test_more_benign_hits_never_improve_the_verdict() -> None:
    previous = RANK[decide(CLEAN).verdict]
    for hits in (1, 5, 50, 5000):
        evidence = dataclasses.replace(CLEAN, benign=(benign(hits=hits), benign("win2022")))
        current = RANK[decide(evidence).verdict]
        assert current <= previous, f"{hits} benign hits gave a better verdict than fewer hits"
        previous = current


def test_rule_that_fires_on_everything_is_not_adopted() -> None:
    evidence = dataclasses.replace(CLEAN, benign=(benign(hits=100_000), benign("win2022")))
    assert decide(evidence).verdict is not Verdict.ADOPT


def test_same_evidence_gives_same_decision() -> None:
    assert decide(CLEAN) == decide(CLEAN)


def test_partial_benign_measurement_is_stated_first() -> None:
    skipped = benign("win7", status=Status.UNVERIFIABLE)
    partial = decide(dataclasses.replace(CLEAN, benign=(benign("win10"), skipped, skipped)))
    assert partial.verdict is Verdict.ADOPT  # 판정은 바꾸지 않는다
    assert "3묶음 중 1묶음" in partial.reasons[0]
    # 기각이나 보류일 때도 맨 앞에 온다.
    noisy = decide(dataclasses.replace(CLEAN, benign=(benign(hits=5000), skipped)))
    assert noisy.verdict is Verdict.REJECT and "2묶음 중 1묶음" in noisy.reasons[0]
    # 전부 쟀으면 적지 않는다.
    assert not any("묶음에서만" in reason for reason in decide(CLEAN).reasons)


# --- 놓친 이벤트에서 옮겨 적은 값 (과제 카드: docs/tasks/U1-copied-values.md) ---------------------

COPIED = ValueCheck("Image|endswith", "\\hostsvc.exe", copied=True)
GENERAL = ValueCheck("OriginalFileName", "net.exe", copied=False)
UNKNOWN = ValueCheck("Hashes|contains", "IMPHASH=1234", copied=None)


def judged(evidence: Evidence, *values: ValueCheck) -> Decision:
    """값 검사 결과를 넣어 판정한다. `decide`가 아직 이것을 보지 않으면 xfail이다."""
    if ".added_values" not in Path(verdict_module.__file__).read_text(encoding="utf-8"):
        pytest.xfail("옮겨 적은 값의 기준은 사용자 과제이고 아직 구현 전이다")
    return decide(dataclasses.replace(evidence, added_values=values))


def test_a_copied_value_puts_the_fix_on_hold() -> None:
    decision = judged(CLEAN, COPIED)
    assert decision.verdict is Verdict.HOLD
    # 사람이 볼 것이므로 어느 필드의 어느 값인지 적혀 있어야 한다.
    assert any(COPIED.key in r and COPIED.value in r for r in decision.reasons)


def test_one_copied_value_among_general_ones_is_enough() -> None:
    assert judged(CLEAN, GENERAL, COPIED, GENERAL).verdict is Verdict.HOLD


def test_every_copied_value_is_named() -> None:
    other = ValueCheck("CommandLine|contains", 'de"le"te', copied=True)
    reasons = judged(CLEAN, COPIED, other).reasons
    assert all(any(v.value in r for r in reasons) for v in (COPIED, other))


def test_values_that_were_not_copied_do_not_block_the_fix() -> None:
    assert judged(CLEAN, GENERAL).verdict is Verdict.ADOPT
    assert judged(CLEAN).verdict is Verdict.ADOPT


def test_a_copied_value_does_not_save_a_fix_that_is_rejected() -> None:
    missed = dataclasses.replace(CLEAN, target=attack(hits=0))
    noisy = dataclasses.replace(CLEAN, benign=(benign(hits=100_000),))
    for evidence in (missed, noisy):
        assert decide(evidence).verdict is Verdict.REJECT
        assert judged(evidence, COPIED).verdict is Verdict.REJECT


def test_a_value_that_could_not_be_checked_is_never_silent() -> None:
    # 채택할지 보류할지는 정하지 않는다. 어느 쪽이든 확인하지 못했다는 것이 사유에 남아야 한다.
    decision = judged(CLEAN, UNKNOWN)
    assert decision.verdict is not Verdict.REJECT
    assert any(UNKNOWN.key in r and UNKNOWN.value in r for r in decision.reasons)


def test_the_measured_log_sets_still_come_first() -> None:
    skipped = benign("win7", status=Status.UNVERIFIABLE)
    partial = dataclasses.replace(CLEAN, benign=(benign("win10"), skipped))
    assert "2묶음 중 1묶음" in judged(partial, COPIED).reasons[0]
