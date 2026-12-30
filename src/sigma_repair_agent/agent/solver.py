"""에이전트로 한 회차를 푼다: 그래프를 만들어 끝까지 돌리고, 결과를 회차 진행 쪽에 돌려준다.

그래프의 상태는 저장해 둔다. 파일을 주면 SQLite에, 주지 않으면 메모리에 둔다. 같은 회차를 다시
풀라고 하면 저장된 상태에서 이어 간다: 끝난 회차는 다시 묻지 않고, 끊긴 회차는 끊긴 곳부터 돈다.
"""

import hashlib
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from sigma_repair_agent import verdict
from sigma_repair_agent.agent.graph import Deps, Options, build_graph, to_attempt
from sigma_repair_agent.agent.routing import Route, Routing, route
from sigma_repair_agent.knowledge.store import Knowledge
from sigma_repair_agent.llm.client import ChatClient
from sigma_repair_agent.llm.models import ModelProfile
from sigma_repair_agent.repair import judge
from sigma_repair_agent.repair.episode import Bench, Solved
from sigma_repair_agent.repair.plain_rag import method_name
from sigma_repair_agent.repair.proposal import Attempt, visible_fields
from sigma_repair_agent.tools.base import LogSet, Scope

# 판정 기준을 적은 파일의 해시. 기준을 고치면 예전 기준으로 끝난 회차를 이어 쓰지 않는다.
CRITERIA = hashlib.sha256(
    Path(verdict.__file__).read_bytes() + Path(judge.__file__).read_bytes()
).hexdigest()
ATTACK_LOGS = "attack"  # 조회 도구에서 공격 로그 묶음을 부르는 이름


class AwaitingApproval(RuntimeError):
    """그래프가 사람의 승인을 기다리며 멈췄다. `question`을 보여 주고 답을 받아 다시 부른다."""

    def __init__(self, thread: str, question: Mapping[str, Any]) -> None:
        super().__init__("사람의 승인을 기다린다")
        self.thread, self.question = thread, question


class AgentSolver:
    def __init__(
        self,
        client: ChatClient,
        profile: ModelProfile,
        knowledge: Knowledge,
        withheld: Iterable[str] = (),
        options: Options | None = None,
        *,
        route: Callable[[Sequence[Attempt], int], Routing] = route,
        checkpoints: Path | None = None,
    ) -> None:
        self.options = options or Options()
        self.withheld = frozenset(withheld)
        self.name = method_name(self.options.method(), profile, self.withheld, self.options.prompt)
        self._client, self._profile, self._route = client, profile, route
        search = self.options.search
        self._knowledge = knowledge.without(self.withheld) if search else Knowledge(())
        self._saver: BaseCheckpointSaver[Any]
        if checkpoints is None:
            self._saver = InMemorySaver()
        else:
            checkpoints.parent.mkdir(parents=True, exist_ok=True)
            self._saver = SqliteSaver(sqlite3.connect(checkpoints, check_same_thread=False))

    def thread(self, bench: Bench) -> str:
        """회차 하나를 가리키는 이름.

        방식, 지금의 룰, 놓친 로그와 함께 판정의 근거(예전 공격, 정상 로그, 켜 둔 검사, 판정 기준)가
        모두 같아야 같은 회차다. 하나라도 바뀌면 저장된 판정을 쓰지 않고 처음부터 다시 검증한다.
        """
        seen = ",".join(sha256 for _, sha256 in bench.seen)
        records = ",".join(map(str, bench.target_records))
        text = "\n".join(
            [self.name, bench.case.rule, bench.target[1], seen, records, *bench.basis, CRITERIA]
        )
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]

    def _scope(self, bench: Bench) -> Scope:
        # 공격 로그 저장소에는 아직 오지 않은 회차의 로그도 들어 있다. 지금까지 온 것만 보이게 한다.
        shown = frozenset({bench.target[1], *(sha for _, sha in bench.seen)})
        logsets = {ATTACK_LOGS: LogSet(bench.visible, shown)}
        logsets.update({name: LogSet(store) for name, store in bench.benign.items()})
        return Scope(
            logsets=logsets,
            fields=visible_fields(bench.case.base_rule),
            rule=bench.case.rule,
            run=bench.run,
        )

    def solve(self, bench: Bench, answer: Mapping[str, Any] | None = None) -> Solved:
        """회차를 푼다. `answer`는 승인을 기다리며 멈춘 회차를 이어 갈 때 주는 사람의 답이다."""
        rule = yaml.safe_load(bench.case.rule)
        deps = Deps(
            bench=bench,
            client=self._client,
            profile=self._profile,
            knowledge=self._knowledge,
            options=self.options,
            scope=self._scope(bench) if self.options.lookups else None,
            route=self._route,
            note=(
                ("rule_id", str(rule.get("id", ""))),
                ("rule_author", str(rule.get("author", ""))),
            ),
        )
        app = build_graph(deps).compile(checkpointer=self._saver)
        thread = self.thread(bench)
        # 분기 함수가 끝내지 않으면 그래프가 멈추지 않는다. 그때는 여기서 오류로 끝난다.
        config: Any = {
            "configurable": {"thread_id": thread},
            "recursion_limit": 12 * (self.options.limit + 2),
        }
        saved = app.get_state(config)
        if saved.values.get("ending"):
            values = saved.values  # 이미 끝난 회차다. 다시 묻지 않는다
        elif answer is not None:
            values = app.invoke(Command(resume=dict(answer)), config)
        elif saved.next:
            values = app.invoke(None, config)  # 끊긴 곳에서 잇는다
        else:
            values = app.invoke({}, config)
        if not values.get("ending"):
            waiting = app.get_state(config).interrupts
            raise AwaitingApproval(thread, waiting[0].value if waiting else {})
        attempts = tuple(to_attempt(raw) for raw in values["attempts"])
        adopted = attempts[-1].proposal if values["ending"] == Route.ADOPT.value else None
        return Solved(
            attempts=attempts,
            adopted=adopted,
            ending=f"{values['ending']}: {values.get('reason', '')}",
            log=tuple(values.get("log", ())),
        )
