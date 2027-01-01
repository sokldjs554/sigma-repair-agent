"""시험용을 열기 전의 점검. 모델에 묻지도, 룰을 고치지도 않는다.

    uv run python scripts/check_final_inputs.py

시험용 실행과 같은 길로 문항을 끝까지 지나가되, 수정안을 하나도 내지 않는다. 그래서 어느 방식의
점수도 알 수 없다. 보는 것은 셋이다.

1. 문항 전부가 오류 없이 끝까지 가는가. 도중에 멈추면 시험을 연 뒤에 코드를 고쳐야 한다.
2. 고치지 않은 룰의 결과가 이미 커밋된 기준 결과와 회차마다 같은가.
3. 첫 질문이 모델에 보낼 수 있는 길이를 넘는 회차가 몇 개인가.
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from multiprocessing import Pool
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_copied_values import BENIGN, SIGMA
from run_method import CACHE, CRITERIA, checks, knowledge

from sigma_repair_agent.evalset.model import DEFAULT_FILES, ROOT, load
from sigma_repair_agent.repair.episode import LoopSolver, prepare, run_item
from sigma_repair_agent.repair.prompt import PROMPT_CHARS, build_messages, prompt_chars, retrieve
from sigma_repair_agent.repair.proposal import Attempt, Case, Proposal

ATTACK = CACHE / "attack-stix" / "enterprise-attack-20.2.json"
VARIANTS = ROOT / "reports" / "baseline-variants.json"


class Silent:
    """첫 질문의 길이만 재고 수정안은 내지 않는다."""

    name = "silent"

    def __init__(self) -> None:
        self.chars: list[int] = []

    def propose(self, case: Case, attempts: Sequence[Attempt]) -> Proposal | None:
        docs = knowledge(str(SIGMA), str(ATTACK))
        self.chars.append(prompt_chars(build_messages(case, retrieve(docs, case))))
        return None


def look(item_id: str) -> dict[str, Any]:
    item = next(i for i in load().items if i.id == item_id)
    rule = (SIGMA / item.rule).read_text(encoding="utf-8")
    silent = Silent()
    workspace = prepare(item, SIGMA, DEFAULT_FILES, CACHE / "final-inputs")
    run = run_item(item, rule, LoopSolver(silent), workspace, BENIGN, **checks(CRITERIA))
    for store in (workspace.visible, workspace.hidden):
        if store is not None:
            store.unlink(missing_ok=True)
    known = json.loads(VARIANTS.read_text(encoding="utf-8"))["items"][item_id]["rounds"]
    different = [
        t.outcome.kind
        for t in run.rounds
        if t.outcome.first_hit != known[t.outcome.kind]["repair"]["own"]
        or list(t.outcome.scoring_hits) != [s["own"] for s in known[t.outcome.kind]["scoring"]]
    ]
    return {"item": item_id, "rounds": len(run.rounds), "chars": silent.chars, "bad": different}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", default="eval", choices=["dev", "eval"])
    args = parser.parse_args()
    with Pool(os.cpu_count()) as pool:
        rows = pool.map(look, [i.id for i in load().split(args.split)], chunksize=1)
    asked = [n for row in rows for n in row["chars"]]
    over = sum(n > PROMPT_CHARS for n in asked)
    bad = [(row["item"], row["bad"]) for row in rows if row["bad"]]
    print(f"문항 {len(rows)}개, 회차 {sum(r['rounds'] for r in rows)}개를 끝까지 지나갔다")
    print(f"물을 회차 {len(asked)}개, 가장 긴 첫 질문 {max(asked, default=0)}자")
    print(f"길이 한도({PROMPT_CHARS}자)를 넘어 묻지 못하는 회차 {over}개")
    print(f"기준 결과와 다른 문항 {len(bad)}개", *bad)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
