"""문항 하나의 회차를 차례로 진행한다.

변형이 하나씩 온다. 지금의 룰이 잡으면 넘어가고, 놓치면 수정하는 쪽(`Fixer`)에 수정안을
받는다. 수정안은 실행 전 검사를 거쳐 실제로 돌려 보고, 채택할지는 사용자 과제 U1의
`decide`가 측정값만으로 정한다. 보류와 기각은 룰을 바꾸지 않는다.

수정하는 쪽에 보여 주는 것과 채점에만 쓰는 것을 저장소부터 나눈다. 수정하는 쪽은 원본과
수정용 로그만 든 저장소의 결과만 받는다. 채점용 로그와 다른 사람의 녹화는 회차가 끝난
뒤에 이 모듈만 돌려 본다.
"""

import sqlite3
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sigma_repair_agent.evalset.model import Item, instance_file
from sigma_repair_agent.logs.readers import ReadReport, read_log
from sigma_repair_agent.logs.store import build_store, read_meta
from sigma_repair_agent.repair.proposal import (
    Attempt,
    Case,
    Fixer,
    LogEvent,
    Proposal,
    check_proposal,
    visible_fields,
)
from sigma_repair_agent.scoring import ItemOutcome, RoundOutcome
from sigma_repair_agent.sigma.runner import RunResult, Status, rule_digest, run_rule
from sigma_repair_agent.verdict import AttackCheck, BenignCheck, Evidence, Verdict, decide

MAX_ATTEMPTS = 8  # 한 회차에서 실행해 볼 수정안의 상한


@dataclass(frozen=True)
class Workspace:
    """문항 하나를 진행하는 데 쓰는 저장소들."""

    visible: Path  # 원본과 수정용 로그. 수정 과정이 결과를 본다
    hidden: Path | None  # 채점용 로그. 수정 과정에 결과를 주지 않는다
    logs: Mapping[str, Path]  # 로그 해시 → 파일


def prepare(item: Item, sigma: Path, files: Path, work: Path) -> Workspace:
    """문항의 로그로 저장소 두 개를 만든다."""
    work.mkdir(parents=True, exist_ok=True)
    logs = {item.sample_sha256: sigma / item.sample}
    scoring = []
    for rnd in item.rounds:
        logs[rnd.repair.sha256] = files / instance_file(item.id, rnd.kind, "repair")
        for index, instance in enumerate(rnd.scoring):
            path = files / instance_file(item.id, rnd.kind, "scoring", index)
            logs[instance.sha256] = path
            scoring.append(path)
    visible, hidden = work / f"{item.id}.visible.sqlite", work / f"{item.id}.hidden.sqlite"
    for store in (visible, hidden):
        store.unlink(missing_ok=True)
    shown = [sigma / item.sample, *(logs[rnd.repair.sha256] for rnd in item.rounds)]
    build_store(shown, visible, name=f"{item.id}.visible")
    if scoring:
        build_store(scoring, hidden, name=f"{item.id}.hidden")
    return Workspace(visible, hidden if scoring else None, logs)


def target_events(
    path: Path, targets: Sequence[int], fields: frozenset[str] | None = None
) -> tuple[LogEvent, ...]:
    """룰이 잡았어야 할 이벤트를 읽는다. `fields`를 주면 그 필드만 남긴다."""
    wanted = set(targets)
    return tuple(
        LogEvent(
            event.record_id,
            {k: v for k, v in event.fields.items() if fields is None or k in fields},
        )
        for event in read_log(path, ReadReport())
        if event.record_id in wanted
    )


@dataclass(frozen=True)
class RoundTrace:
    outcome: RoundOutcome
    attempts: tuple[Attempt, ...]
    rule_sha256: str  # 회차가 끝난 뒤의 룰


@dataclass(frozen=True)
class ItemRun:
    item_id: str
    outcome: ItemOutcome
    rounds: tuple[RoundTrace, ...]
    final_rule: str
    history: tuple[Proposal, ...] = field(default=())


def _hits(result: RunResult) -> Counter[str]:
    return Counter(m.file_sha256 for m in result.matches)


def _detected(result: RunResult, sha256: str) -> bool:
    return result.status is Status.OK and _hits(result)[sha256] > 0


def run_item(
    item: Item,
    base_rule: str,
    fixer: Fixer,
    workspace: Workspace,
    benign: Mapping[str, Path],
    *,
    max_attempts: int = MAX_ATTEMPTS,
) -> ItemRun:
    cache: dict[tuple[str, Path], RunResult] = {}

    def run(rule: str, store: Path, timeout_s: float = 60.0) -> RunResult:
        key = (rule, store)
        if key not in cache:
            cache[key] = run_rule(rule, store, timeout_s=timeout_s)
        return cache[key]

    sizes = {}
    for name, store in benign.items():
        with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
            sizes[name] = int(read_meta(db)["events"])

    def benign_hits(rule: str) -> int:
        results = [run(rule, store, 300.0) for store in benign.values()]
        return sum(len(r.matches) for r in results if r.status is Status.OK)

    def evidence(
        candidate: str, current: str, target: tuple[str, str], seen: list[tuple[str, str]]
    ) -> Evidence:
        after, before = run(candidate, workspace.visible), run(current, workspace.visible)
        name, sha256 = target
        check = AttackCheck(name, after.status, _hits(after)[sha256])
        earlier = tuple(
            AttackCheck(n, after.status, _hits(after)[s], detected_before=_detected(before, s))
            for n, s in seen
        )
        if not check.detected:
            # 놓친 공격을 못 잡으면 어차피 기각이다. 큰 정상 로그를 돌리지 않는다.
            return Evidence(check, earlier)
        checks = []
        for set_name, store in benign.items():
            new, old = run(candidate, store, 300.0), run(current, store, 300.0)
            checks.append(
                BenignCheck(
                    set_name,
                    new.status,
                    len(new.matches),
                    sizes[set_name],
                    hits_before=len(old.matches) if old.status is Status.OK else None,
                )
            )
        return Evidence(check, earlier, tuple(checks))

    shown = visible_fields(base_rule)
    rule = base_rule
    history: list[Proposal] = []
    seen: list[tuple[str, str]] = [("원본", item.sample_sha256)]
    benign_before = benign_hits(rule)
    traces: list[RoundTrace] = []
    for rnd in item.rounds:
        start = run(rule, workspace.visible)
        first_hit = _detected(start, rnd.repair.sha256)
        caught_before = [sha for _, sha in seen if _detected(start, sha)]
        attempts: list[Attempt] = []
        adopted = False
        if not first_hit:
            case = Case(
                base_rule=base_rule,
                rule=rule,
                missed=target_events(workspace.logs[rnd.repair.sha256], item.targets, shown),
                earlier=tuple(
                    target_events(workspace.logs[s], item.targets, shown) for _, s in seen
                ),
                history=tuple(history),
            )
            while len(attempts) < max_attempts:
                proposal = fixer.propose(case, attempts)
                if proposal is None:
                    break
                problems = check_proposal(proposal, case)
                if problems:
                    attempts.append(Attempt(proposal, tuple(problems), None))
                    continue
                target = (f"{rnd.kind} 변형", rnd.repair.sha256)
                decision = decide(evidence(proposal.rule, rule, target, seen))
                attempts.append(Attempt(proposal, (), decision))
                if decision.verdict is Verdict.ADOPT:
                    rule = proposal.rule
                    history.append(proposal)
                    adopted = True
                    break
        end = run(rule, workspace.visible)
        if workspace.hidden is None:
            scoring_hits: tuple[bool, ...] = ()
        else:
            hidden = run(rule, workspace.hidden)
            scoring_hits = tuple(_detected(hidden, s.sha256) for s in rnd.scoring)
        outcome = RoundOutcome(
            kind=rnd.kind,
            first_hit=first_hit,
            adopted=adopted,
            scoring_hits=scoring_hits,
            earlier_total=len(caught_before),
            earlier_lost=sum(not _detected(end, sha) for sha in caught_before),
            benign_hits=benign_hits(rule),
        )
        traces.append(RoundTrace(outcome, tuple(attempts), rule_digest(rule)))
        seen.append((f"{rnd.kind} 변형", rnd.repair.sha256))
    return ItemRun(
        item.id,
        ItemOutcome(item.id, benign_before, tuple(t.outcome for t in traces)),
        tuple(traces),
        rule,
        tuple(history),
    )
