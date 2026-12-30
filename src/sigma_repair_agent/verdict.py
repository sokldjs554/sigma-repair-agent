"""룰 수정안을 채택할지, 보류할지, 기각할지 정한다.

판정은 실행 결과(`Evidence`)와 여기 적힌 기준만으로 내린다. LLM은 관여하지 않는다.

`decide`는 사용자 과제 U1이다. 과제 설명은 docs/tasks/U1.md에 있다.
"""

from dataclasses import dataclass
from enum import StrEnum

from sigma_repair_agent.sigma.runner import Status


class Verdict(StrEnum):
    ADOPT = "adopt"  # 채택: 이 수정안으로 룰을 바꾼다
    HOLD = "hold"  # 보류: 지금 자료로는 정할 수 없다. 사람이 본다
    REJECT = "reject"  # 기각: 이 수정안은 쓰지 않는다


@dataclass(frozen=True)
class AttackCheck:
    """공격 로그 묶음 하나에 수정안을 돌린 결과."""

    name: str
    status: Status
    hits: int
    # 고치기 전 룰이 이 공격을 잡고 있었는가. 처음 보는 공격이면 False.
    detected_before: bool = False

    @property
    def detected(self) -> bool:
        return self.status is Status.OK and self.hits > 0


@dataclass(frozen=True)
class BenignCheck:
    """정상 로그 묶음 하나에 수정안을 돌린 결과."""

    name: str
    status: Status
    # 걸린 건수. 같은 프로세스 실행이 Security와 Sysmon에 모두 남은 것은 한 건으로 센다.
    hits: int
    events: int  # 묶음에 든 이벤트 수
    # 고치기 전 룰이 같은 묶음에서 걸렸던 건수. 새 룰이면 None.
    hits_before: int | None = None


@dataclass(frozen=True)
class ValueCheck:
    """수정안이 새로 더한 조건 값 하나를 따로 돌려 본 결과."""

    key: str  # `필드|수식어`. 필드 없이 쓴 값이면 비어 있다
    value: str
    # True: 놓친 공격에는 맞고 예전 공격에는 하나도 맞지 않는다. 놓친 이벤트에서 옮겨 적은 값이다.
    # False: 그렇지 않다. None: 이 값만 따로 돌려 보지 못해 알 수 없다.
    copied: bool | None
    # 새로 더한 예외의 값인가. 그러면 `key`는 `묶음 이름 / 필드|수식어`이고, 그 값에 맞는 이벤트가
    # 가진 로그 어디에도 없을 때 `copied`가 None이다.
    exclusion: bool = False
    # `copied`가 True인 까닭이, 놓친 이벤트에서 본 차이를 본 자리에만 허용한 정규식이기 때문인가.
    seen_places_only: bool = False


@dataclass(frozen=True)
class Evidence:
    # 이번에 놓쳐서 수정의 계기가 된 공격
    target: AttackCheck
    # 이전 회차까지 다뤘던 공격들
    earlier_attacks: tuple[AttackCheck, ...] = ()
    benign: tuple[BenignCheck, ...] = ()
    # 수정안이 새로 더한 값들. 이 검사를 켜지 않은 실행에서는 비어 있다.
    added_values: tuple[ValueCheck, ...] = ()
    # 원래 룰이 명령줄에서 찾던 말 가운데 수정안이 더는 가리지 않는 것. `decide`는 보지 않고
    # `repair/judge.py`가 본다.
    lost_words: tuple[str, ...] = ()


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    # 사람이 읽을 사유. 어떤 측정값 때문에 이 판정이 나왔는지 적는다.
    reasons: tuple[str, ...]


# 판정 기준
#
# 기각 사유가 하나라도 있으면 기각, 없고 보류 사유가 있으면 보류, 둘 다 없으면 채택이다.
# - 기각: 수정안이 나쁘다는 것이 측정으로 확인됐다. 룰을 실행할 수 없거나, 놓친 공격을 여전히
#   못 잡거나, 잡던 공격을 놓치거나, 오탐이 크게 늘었다.
# - 보류: 나쁘다고도 좋다고도 측정하지 못했다.
#
# 1. 정상 로그에서 몇 건까지 채택하는가: 묶음마다 보고, 새로 늘어난 건수가 0이어야 한다.
#    - 0건이 지나치게 엄격하지 않다. 정상 로그 세 묶음에 SigmaHQ 룰 2,845개를 돌렸을 때 걸린
#      룰은 공식 도구 기준으로 묶음마다 22~40개(약 1%)였다(docs/runner.md).
#    - 비율로 보지 않는다. 분모(13만~78만 건)가 대부분 룰과 무관한 이벤트라서, 0.001%만 허용해도
#      큰 묶음에서는 7건이 통과한다.
#    - 합치지 않는다. 묶음은 서로 다른 환경이라, 한 환경에서 늘어난 오탐을 다른 환경에서 줄어든
#      것으로 상쇄하면 안 된다.
# 2. 고치기 전과 비교하는가, 절대 기준인가: 둘 다 본다. 원래 3건이던 룰이 고친 뒤에도 3건이면
#    채택한다. 채택하지 않으면 오탐은 그대로인 채 공격만 계속 놓친다. 다만 늘지 않았어도
#    BENIGN_LIMIT을 넘으면 보류한다. 원래 시끄럽던 룰을 자동으로 다시 승인하지 않기 위해서다.
#    고치기 전 건수가 없으면(새 룰) 0건으로 본다.
#    한계: 건수만 비교하므로, 같은 3건이 서로 다른 이벤트로 바뀐 것은 알아채지 못한다.
# 3. 기준을 넘으면: 늘어난 건수가 BENIGN_LIMIT 이하면 보류, 넘으면 기각이다. 정상 로그에서 걸린 것이
#    전부 오탐인지는 아직 판단하지 않았으므로(docs/data-sources.md 측정 2) 몇 건은 사람이 본다.
# 4. 예전 공격이 UNVERIFIABLE이면: 잡고 있던 공격이면 보류다. 회귀가 없다는 것이 전부 확인돼야
#    채택한다. 원래 못 잡던 공격이면 잃을 탐지가 없으므로 막지 않고 사유에만 적는다.
#    ERROR는 어느 쪽이든 보류다. 시간 초과처럼 룰 자체의 문제일 수 있다.
# 5. 고치기 전에도 못 잡던 예전 공격을 여전히 못 잡으면: 막지 않고 사유에만 적는다. 막으면 못 잡는
#    공격 하나가 이후의 모든 수정을 막는다.
# 6. 놓친 이벤트에서 옮겨 적은 값이 있으면: 기각이 아니라 보류다. 놓친 공격을 실제로 잡고 잃은
#    것도 없어 나쁘다고 측정되지는 않았다. 다만 다르게 바꾼 공격도 잡는다는 근거가 없다. 검사도
#    "예전 공격에는 안 맞는다"를 볼 뿐이라, 예전 공격이 적으면 맞는 값을 옮겨 적었다고 볼 수 있어
#    사람이 확인한다.
# 7. 옮겨 적었는지 알 수 없는 값(None)이 있으면: 보류다. 검증하지 못한 것은 통과로 치지 않는다(4번과
#    같다). 필드가 로그에 없을 때 말고도 실행 실패나 돌려 보는 값의 상한을 넘긴 경우에도 생긴다.
#    저장된 채택 180건에는 없어서, 이 기준 때문에 사람에게 더 가는 것은 지금 자료로는 없다.
#
# 과제에 없지만 정해야 했던 것: 정상 로그 일부만 UNVERIFIABLE이면 그 묶음은 측정에서 빼고 사유에
# 적는다. 몇 묶음 중 몇 묶음을 쟀는지는 사유 맨 앞에 밝힌다. 측정된 묶음이 하나도 없으면 보류다.
# 전부 측정돼야 한다고 하면 win7-x86 묶음 하나만으로 SigmaHQ 룰 3,042개 중 517개(17%)가 룰의 품질과
# 무관하게 보류된다. ERROR는 하나라도 있으면 보류다.

# 묶음 하나에서 사람이 하나씩 볼 만한 건수의 상한. 알려진 오탐을 뺀 뒤에도 남은 SigmaHQ 룰 세 개는
# 3~4건이었고, 일부러 넓게 쓴 룰은 Windows 7 묶음에서 실행으로 세어 14번이었다. 그 사이의 값으로
# 골랐다. U3에서 수정안 룰 네 개를 더 보았지만 바꿀 근거가 없어 그대로 둔다(docs/benign-review.md).
BENIGN_LIMIT = 10

_CANNOT_RUN = (Status.INVALID_RULE, Status.UNSUPPORTED)


def decide(evidence: Evidence) -> Decision:
    """[과제 U1] 측정 결과를 받아 채택·보류·기각과 그 사유를 돌려준다."""
    reject: list[str] = []
    hold: list[str] = []
    notes: list[str] = []

    target = evidence.target
    if target.status in _CANNOT_RUN:
        reject.append(f"놓친 공격 {target.name}: 룰을 실행할 수 없다({target.status.value})")
    elif target.status is not Status.OK:
        hold.append(f"놓친 공격 {target.name}: 탐지를 확인하지 못했다({target.status.value})")
    elif not target.detected:
        reject.append(f"놓친 공격 {target.name}: 여전히 잡지 못한다")
    else:
        notes.append(f"놓친 공격 {target.name}: {target.hits}건 잡았다")

    for attack in evidence.earlier_attacks:
        label = f"예전 공격 {attack.name}"
        if attack.status in _CANNOT_RUN:
            reject.append(f"{label}: 룰을 실행할 수 없다({attack.status.value})")
        elif attack.status is Status.ERROR:
            hold.append(f"{label}: 실행 중 실패해 회귀를 확인하지 못했다")
        elif attack.detected:
            notes.append(f"{label}: {attack.hits}건 잡았다")
        elif not attack.detected_before:
            notes.append(
                f"{label}: 고치기 전에도 못 잡았고 지금도 확인된 탐지가 없다({attack.status.value})"
            )
        elif attack.status is Status.OK:
            reject.append(f"{label}: 잡던 공격을 놓친다")
        else:
            hold.append(f"{label}: 회귀를 확인하지 못했다({attack.status.value})")

    for logs in evidence.benign:
        label = f"정상 로그 {logs.name}"
        if logs.status in _CANNOT_RUN:
            reject.append(f"{label}: 룰을 실행할 수 없다({logs.status.value})")
        elif logs.status is Status.ERROR:
            hold.append(f"{label}: 실행 중 실패해 오탐을 재지 못했다")
        elif logs.status is not Status.OK:
            notes.append(f"{label}: 평가할 수 없어 오탐 측정에서 뺐다({logs.status.value})")
        else:
            before = logs.hits_before or 0
            added = logs.hits - before
            measured = f"{label}: {logs.events}건 중 {logs.hits}건 걸렸다(고치기 전 {before}건)"
            if added > BENIGN_LIMIT:
                reject.append(f"{measured}. 늘어난 건수가 상한 {BENIGN_LIMIT}건을 넘는다")
            elif added > 0:
                hold.append(f"{measured}. 늘어난 {added}건을 사람이 봐야 한다")
            elif logs.hits > BENIGN_LIMIT:
                hold.append(f"{measured}. 늘지 않았지만 상한 {BENIGN_LIMIT}건을 넘는다")
            else:
                notes.append(measured)

    for added_value in evidence.added_values:
        if added_value.copied is False:
            continue
        where = f"{added_value.key or '(필드 없음)'}: {added_value.value}"
        if added_value.copied:
            hold.append(f"놓친 이벤트에서 옮겨 적은 값이다. {where}")
        else:
            hold.append(f"옮겨 적은 값인지 확인하지 못했다. {where}")

    measured_sets = sum(logs.status is Status.OK for logs in evidence.benign)
    if measured_sets == 0:
        hold.append("오탐을 잰 정상 로그가 하나도 없다")

    # 일부 묶음에서만 쟀으면 "0건"의 근거가 그만큼 약하다. 판정은 바꾸지 않고 맨 앞에 밝힌다.
    coverage: list[str] = []
    if 0 < measured_sets < len(evidence.benign):
        coverage.append(
            f"정상 로그 {len(evidence.benign)}묶음 중 {measured_sets}묶음에서만 오탐을 쟀다"
        )

    if reject:
        verdict = Verdict.REJECT
    elif hold:
        verdict = Verdict.HOLD
    else:
        verdict = Verdict.ADOPT
    # 측정 범위 다음에는 판정을 가른 사유가 먼저 오게 한다.
    return Decision(verdict, tuple(coverage + reject + hold + notes))
