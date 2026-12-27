"""비교 대상 2, 일반 RAG: 자료를 찾아 붙이고 LLM에 한 번 물어 수정안을 받는다.

한 회차에 한 번만 묻는다. 수정안을 실행한 결과는 돌려주지 않는다. 그래서 틀린 수정안을
고칠 기회가 없다. 실행 결과를 보고 다시 고치는 것이 4단계 에이전트와의 차이다.
"""

from collections.abc import Iterable, Sequence

import yaml

from sigma_repair_agent.knowledge.store import Knowledge
from sigma_repair_agent.llm.client import ChatClient, Request
from sigma_repair_agent.llm.models import ModelProfile
from sigma_repair_agent.repair.prompt import (
    PROMPT_CHARS,
    build_messages,
    parse_answer,
    prompt_chars,
    retrieve,
)
from sigma_repair_agent.repair.proposal import Attempt, Case, Proposal


def method_name(method: str, profile: ModelProfile, withheld: Iterable[str]) -> str:
    return f"{method}.{profile.name}" + "".join(f"-{kind}" for kind in sorted(withheld))


class PlainRagFixer:
    def __init__(
        self,
        client: ChatClient,
        profile: ModelProfile,
        knowledge: Knowledge,
        withheld: Iterable[str] = (),
    ) -> None:
        self.withheld = frozenset(withheld)
        self.name = method_name("plain_rag", profile, self.withheld)
        self._client, self._profile = client, profile
        self._knowledge = knowledge.without(self.withheld)

    def request(self, case: Case) -> Request:
        rule = yaml.safe_load(case.rule)
        note = (("rule_id", str(rule.get("id", ""))), ("rule_author", str(rule.get("author", ""))))
        return Request(
            model=self._profile.served,
            messages=build_messages(case, retrieve(self._knowledge, case)),
            max_tokens=self._profile.max_tokens,
            extra=self._profile.extra,
            note=note,
        )

    def propose(self, case: Case, attempts: Sequence[Attempt]) -> Proposal | None:
        if attempts:
            return None  # 한 번만 묻는다
        request = self.request(case)
        if prompt_chars(request.messages) > PROMPT_CHARS:
            # 잘라서 보내면 룰의 일부만 보고 고치게 된다. 묻지 않고 실패로 적는다.
            return Proposal("", "", (), invalid="룰과 로그가 모델에 보낼 수 있는 길이를 넘는다")
        reply = self._client.complete(request)
        return parse_answer(reply.text, case)
