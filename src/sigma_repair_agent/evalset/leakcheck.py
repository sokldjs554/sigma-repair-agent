"""평가셋에서 정답이 새는 길을 찾는다. 하나라도 있으면 평가를 돌리지 않는다.

연습용은 에이전트를 만드는 동안 들여다보고 예시를 뽑는 문항이고, 시험용은 마지막에만
쓰는 문항이다.
수정용 로그는 놓쳤을 때 수정 과정에 보여 주고, 채점용 로그는 보여 주지 않는다.
"""

from collections import Counter

from sigma_repair_agent.evalset.model import Evalset
from sigma_repair_agent.variants.mutations import KINDS, RELOCATE_POOL, RENAME_POOL

_POOLS = {"rename": RENAME_POOL, "relocate": RELOCATE_POOL}


def _pool_value(param: str) -> str:
    return param.split("=", 1)[1]


def check(evalset: Evalset) -> list[str]:
    """위반을 사람이 읽을 문장으로 돌려준다. 없으면 빈 목록이다."""
    problems: list[str] = []
    dev, test = evalset.split("dev"), evalset.split("eval")

    for item_id, count in Counter(item.id for item in evalset.items).items():
        if count > 1:
            problems.append(f"문항 {item_id}가 {count}번 나온다")
    if len(dev) + len(test) != len(evalset.items):
        problems.append("연습용도 시험용도 아닌 문항이 있다")

    # 1. 연습용과 시험용이 공격 기법, 샘플 파일, 명령을 공유하지 않는다.
    shared = [
        (
            "공격 기법",
            {t for i in dev for t in i.techniques} & {t for i in test for t in i.techniques},
        ),
        ("샘플 파일", {i.sample_sha256 for i in dev} & {i.sample_sha256 for i in test}),
        ("명령", {i.command_sha256 for i in dev} & {i.command_sha256 for i in test}),
    ]
    for label, overlap in shared:
        if overlap:
            problems.append(f"연습용과 시험용에 같은 {label}이(가) 있다: {sorted(overlap)[:5]}")

    # 2. 2026년 이후 룰은 연습용에 넣지 않는다.
    for item in dev:
        if item.recent:
            problems.append(f"2026년 이후 룰이 연습용에 있다: {item.id}")

    # 3. 회차의 변형 종류는 목록에 적힌 것이고, 한 문항에 같은 종류가 두 번 나오지 않는다.
    #    종류마다 번갈아 그 종류의 지식을 빼고 재므로, 회차가 어느 종류인지가 분명해야 한다.
    if len(set(evalset.kinds)) != len(evalset.kinds) or not set(evalset.kinds) <= set(KINDS):
        problems.append("변형 종류 목록에 모르는 종류가 있거나 같은 종류가 두 번 있다")
    for item in evalset.items:
        kinds = [rnd.kind for rnd in item.rounds]
        for kind in sorted(set(kinds) - set(evalset.kinds)):
            problems.append(f"{item.id}: 목록에 없는 변형 종류 {kind}")
        if len(set(kinds)) != len(kinds):
            problems.append(f"{item.id}: 같은 변형 종류의 회차가 두 번 있다")

    # 4. 수정 과정에 보여 주는 로그와 채점용 로그가 겹치지 않는다. 원본과도 겹치지 않는다.
    repair = {r.repair.sha256 for i in evalset.items for r in i.rounds}
    scoring = {s.sha256 for i in evalset.items for r in i.rounds for s in r.scoring}
    originals = {i.sample_sha256 for i in evalset.items}
    if repair & scoring:
        problems.append(f"수정용이면서 채점용인 로그가 {len(repair & scoring)}개 있다")
    if (repair | scoring) & originals:
        problems.append("원본과 내용이 같은 변형 로그가 있다")
    for item in evalset.items:
        for rnd in item.rounds:
            hashes = [rnd.repair.sha256, *(s.sha256 for s in rnd.scoring)]
            if len(set(hashes)) != len(hashes):
                problems.append(f"{item.id} {rnd.kind}: 한 회차 안에 같은 로그가 두 번 있다")

    # 5. 이름이나 폴더를 바꿔 넣는 종류는 수정용 값과 채점용 값이 다른 묶음에서 나온다.
    for kind, pool in _POOLS.items():
        if set(pool["repair"]) & set(pool["scoring"]):
            problems.append(f"{kind}: 수정용 값과 채점용 값의 묶음이 겹친다")
        for item in evalset.items:
            for rnd in item.rounds:
                if rnd.kind != kind:
                    continue
                if _pool_value(rnd.repair.param) not in pool["repair"]:
                    problems.append(f"{item.id} {kind}: 수정용 값이 수정용 묶음 밖에서 나왔다")
                for instance in rnd.scoring:
                    if _pool_value(instance.param) not in pool["scoring"]:
                        problems.append(f"{item.id} {kind}: 채점용 값이 채점용 묶음 밖에서 나왔다")
    return problems
