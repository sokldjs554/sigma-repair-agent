"""문항 하나의 회차를 차례로 진행한다.

변형이 하나씩 온다. 지금의 룰이 잡으면 넘어가고, 놓치면 수정하는 쪽(`Fixer`)에 수정안을
받는다. 수정안은 실행 전 검사를 거쳐 실제로 돌려 보고, 채택할지는 사용자 과제 U1의
`decide`가 측정값만으로 정한다. 보류와 기각은 룰을 바꾸지 않는다.

수정하는 쪽에 보여 주는 것과 채점에만 쓰는 것을 저장소부터 나눈다. 수정하는 쪽은 원본과
수정용 로그만 든 저장소의 결과만 받는다. 채점용 로그와 다른 사람의 녹화는 회차가 끝난
뒤에 이 모듈만 돌려 본다.

한 회차를 푸는 방법은 갈아 끼울 수 있다(`Solver`). 비교 대상은 수정안을 차례로 받아 돌려 보는
단순한 반복(`LoopSolver`)이고, 에이전트는 상태 그래프다. 어느 쪽이든 `Bench`가 주는 것만 쓸 수
있고, `Bench`에는 채점용 로그가 없다.
"""

import sqlite3
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from sigma_repair_agent.evalset.model import Item, instance_file
from sigma_repair_agent.logs.readers import ReadReport, read_log
from sigma_repair_agent.logs.starts import count_starts
from sigma_repair_agent.logs.store import build_store, read_meta
from sigma_repair_agent.repair.copied import added_values, looked_for_fields
from sigma_repair_agent.repair.judge import judge
from sigma_repair_agent.repair.neighbours import Neighbour, lost_words, neighbours_of
from sigma_repair_agent.repair.proposal import (
    Attempt,
    Case,
    Fixer,
    LogEvent,
    Problem,
    Proposal,
    explain_proposal,
    visible_fields,
)
from sigma_repair_agent.scoring import ItemOutcome, RoundOutcome
from sigma_repair_agent.sigma.runner import RunResult, Status, rule_digest, run_rule
from sigma_repair_agent.verdict import (
    AttackCheck,
    BenignCheck,
    Evidence,
    ValueCheck,
    Verdict,
)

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


def _on(run: Callable[[str, Path], RunResult], store: Path) -> Callable[[str], RunResult]:
    """저장소를 정해 둔 실행 함수."""
    return lambda text: run(text, store)


def check_values(
    before: str,
    after: str,
    run: Callable[[str], RunResult],
    target: tuple[str, str],
    seen: Sequence[tuple[str, str]],
    records: Sequence[int],
    ordinary: Sequence[Callable[[str], RunResult]] = (),
    check_options: bool = False,
) -> tuple[ValueCheck, ...]:
    """새로 더한 값을 놓친 로그와 예전 공격 로그의, 룰이 잡았어야 할 이벤트에 견준다."""
    missed = {(target[1], record) for record in records}
    earlier = {(sha256, record) for _, sha256 in seen for record in records}
    return added_values(before, after, run, missed, earlier, ordinary, check_options)


@dataclass(frozen=True)
class Bench:
    """한 회차에서 수정안을 검사하고 돌려 보는 데 쓸 수 있는 것 전부.

    채점용 로그와 다른 사람의 녹화는 여기에 없다. 회차를 푸는 쪽은 이것만 받는다.
    """

    case: Case
    visible: Path  # 원본과 수정용 로그의 저장소
    benign: Mapping[str, Path]  # 정상 로그 저장소들
    target: tuple[str, str]  # 이번에 놓친 로그의 (이름, 해시). 이름은 모델에 보여 주지 않는다
    seen: tuple[tuple[str, str], ...]  # 예전 공격 로그들의 (이름, 해시)
    target_records: tuple[int, ...]  # 로그 안에서 룰이 잡았어야 할 이벤트의 기록 번호
    run: Callable[[str, Path], RunResult]  # 룰을 저장소 하나에 돌린다(결과를 기억해 둔다)
    measure: Callable[[str], Evidence]  # 수정안을 놓친 공격, 예전 공격, 정상 로그에 돌린다
    # 무엇에 견줘 재는가: 정상 로그의 내용과 켜 둔 검사. 이것이 다르면 예전 판정을 쓸 수 없다.
    basis: tuple[str, ...] = ()

    def explain(self, proposal: Proposal) -> list[Problem]:
        """실행 전 검사. 걸린 것이 있으면 수정안을 돌리지 않는다."""
        return explain_proposal(proposal, self.case)

    def added(self, rule: str, check_options: bool = False) -> tuple[ValueCheck, ...]:
        """고친 룰이 새로 더한 조건 값과, 놓친 이벤트에서 옮겨 적은 값인지."""
        return check_values(
            self.case.rule,
            rule,
            self.probe,
            self.target,
            self.seen,
            self.target_records,
            [_on(self.run, store) for store in self.benign.values()],
            check_options,
        )

    def probe(self, text: str) -> RunResult:
        return self.run(text, self.visible)


@dataclass(frozen=True)
class Solved:
    """한 회차를 푼 결과."""

    attempts: tuple[Attempt, ...]
    adopted: Proposal | None  # 채택된 수정안. 없으면 룰을 바꾸지 않는다
    ending: str = ""  # 회차가 어떻게 끝났는지. 반복만 하는 방식은 적지 않는다
    log: tuple[Mapping[str, object], ...] = ()  # 회차 안에서 있었던 일. 방식마다 적는 것이 다르다


@runtime_checkable
class Solver(Protocol):
    name: str

    def solve(self, bench: Bench) -> Solved: ...


class LoopSolver:
    """수정안을 차례로 받아 돌려 본다. 채택되거나, 더 낼 것이 없거나, 상한에 닿으면 끝난다."""

    def __init__(self, fixer: Fixer, max_attempts: int = MAX_ATTEMPTS) -> None:
        self.name, self._fixer, self._max = fixer.name, fixer, max_attempts

    def solve(self, bench: Bench) -> Solved:
        attempts: list[Attempt] = []
        while len(attempts) < self._max:
            proposal = self._fixer.propose(bench.case, attempts)
            if proposal is None:
                break
            problems = [problem.ko for problem in bench.explain(proposal)]
            if problems:
                attempts.append(Attempt(proposal, tuple(problems), None))
                continue
            decision = judge(bench.measure(proposal.rule))
            attempts.append(Attempt(proposal, (), decision))
            if decision.verdict is Verdict.ADOPT:
                return Solved(tuple(attempts), proposal)
        return Solved(tuple(attempts), None)


@dataclass(frozen=True)
class RoundTrace:
    outcome: RoundOutcome
    attempts: tuple[Attempt, ...]
    rule_sha256: str  # 회차가 끝난 뒤의 룰
    ending: str = ""
    log: tuple[Mapping[str, object], ...] = ()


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
    fixer: Fixer | Solver,
    workspace: Workspace,
    benign: Mapping[str, Path],
    *,
    max_attempts: int = MAX_ATTEMPTS,
    check_copied: bool = False,
    check_options: bool = False,
    check_conditions: bool = False,
) -> ItemRun:
    """문항 하나를 끝까지 진행한다.

    `check_copied`를 켜면 수정안이 새로 더한 값의 검사 결과도 판정에 넘긴다. 끄면 이 검사가
    생기기 전의 기준 그대로다. 그때 돌린 실행을 재생할 때 끈다.
    `check_options`까지 켜면 본 자리에만 허용한 정규식도 옮겨 적은 값으로 친다(기준 3판).
    `check_conditions`를 켜면 원래 찾던 조건을 잃었는지도 본다(기준 4판).
    """
    solver: Solver = fixer if isinstance(fixer, Solver) else LoopSolver(fixer, max_attempts)
    cache: dict[tuple[str, Path], RunResult] = {}

    slow = set(benign.values())

    def run(rule: str, store: Path) -> RunResult:
        # 제한 시간은 저장소로 정한다. 같은 (룰, 저장소)를 누가 먼저 돌리든 결과가 같아야 한다.
        key = (rule, store)
        if key not in cache:
            cache[key] = run_rule(rule, store, timeout_s=300.0 if store in slow else 60.0)
        return cache[key]

    sizes, basis = {}, [f"check_copied={check_copied}", f"check_options={check_options}"]
    basis.append(f"check_conditions={check_conditions}")
    for name, store in sorted(benign.items()):
        with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
            meta = read_meta(db)
        sizes[name] = int(meta["events"])
        basis.append(f"{name}={meta['logset_sha256']}")

    near: list[Neighbour] = []
    if check_conditions:
        # 문항마다 한 번 만들어 문항이 끝날 때까지 쓴다.
        scratch = tempfile.TemporaryDirectory(prefix="neighbours-")
        near = neighbours_of(base_rule, workspace.logs[item.sample_sha256], Path(scratch.name))

    starts: dict[tuple[str, Path], int] = {}

    def started(rule: str, store: Path) -> int:
        """정상 로그에서 걸린 실행 수. 두 로그에 모두 남은 실행은 한 번으로 센다."""
        key = (rule, store)
        if key not in starts:
            starts[key] = count_starts(store, [m.event_row for m in run(rule, store).matches])
        return starts[key]

    def benign_hits(rule: str) -> int:
        return sum(started(rule, s) for s in benign.values() if run(rule, s).status is Status.OK)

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
            new, old = run(candidate, store), run(current, store)
            status, hits = new.status, started(candidate, store)
            blind = set(new.missing_fields) & looked_for_fields(candidate)
            if status is Status.OK and blind and hits <= started(current, store):
                # 찾는 필드가 이 묶음에 기록되지 않았다. 걸릴 수 없어서 안 걸린 것이라 오탐을 쟀다고
                # 할 수 없다. 그런데도 더 걸렸다면 그것은 측정된 오탐이므로 그대로 둔다.
                status, hits = Status.UNVERIFIABLE, 0
            checks.append(
                BenignCheck(
                    set_name,
                    status,
                    hits,
                    sizes[set_name],
                    hits_before=started(current, store) if old.status is Status.OK else None,
                )
            )
        added: tuple[ValueCheck, ...] = ()
        if check_copied:
            added = check_values(
                current,
                candidate,
                lambda text: run(text, workspace.visible),
                target,
                seen,
                item.targets,
                [_on(run, store) for store in benign.values()],
                check_options,
            )
        lost = lost_words(candidate, near, run)
        return Evidence(check, earlier, tuple(checks), added, lost)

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
        solved = Solved((), None)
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
            target = (f"{rnd.kind} 변형", rnd.repair.sha256)
            current, known = rule, list(seen)

            def measure(
                candidate: str,
                current: str = current,
                target: tuple[str, str] = target,
                known: list[tuple[str, str]] = known,
            ) -> Evidence:
                return evidence(candidate, current, target, known)

            bench = Bench(
                case=case,
                visible=workspace.visible,
                benign=benign,
                target=target,
                seen=tuple(seen),
                target_records=tuple(item.targets),
                run=run,
                measure=measure,
                basis=tuple(basis),
            )
            solved = solver.solve(bench)
            if solved.adopted is not None:
                # 채택은 판정이 채택일 때만 된다. 푸는 쪽이 무엇을 돌려주든 여기서 다시 확인한다.
                last = solved.attempts[-1] if solved.attempts else None
                agreed = (
                    last is not None
                    and last.proposal == solved.adopted
                    and last.decision is not None
                    and last.decision.verdict is Verdict.ADOPT
                )
                if not agreed:
                    raise RuntimeError("판정이 채택이 아닌 수정안이 채택으로 돌아왔다")
                rule = solved.adopted.rule
                history.append(solved.adopted)
        attempts, adopted = solved.attempts, solved.adopted is not None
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
        traces.append(
            RoundTrace(outcome, tuple(attempts), rule_digest(rule), solved.ending, solved.log)
        )
        seen.append((f"{rnd.kind} 변형", rnd.repair.sha256))
    return ItemRun(
        item.id,
        ItemOutcome(item.id, benign_before, tuple(t.outcome for t in traces)),
        tuple(traces),
        rule,
        tuple(history),
    )
