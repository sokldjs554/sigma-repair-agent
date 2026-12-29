"""같은 요청을 다른 실행에서 다시 물었을 때 모델의 답이 얼마나 달라졌는지 센다.

    uv run python scripts/compare_repeated_answers.py

모델은 온도 0으로 돌지만 GPU에서는 같은 요청에도 답이 달라질 수 있다. 실행 여러 개의 저장된 응답
가운데 요청의 열쇠가 같은 것을 짝지어 견준다. 걸린 시간까지 같은 것은 앞의 답을 그대로 다시 쓴
것이므로 세지 않는다. 같은 조건을 통째로 되풀이한 것이 아니라, 우연히 겹친 요청을 본 것이다.
"""

import json
from collections import defaultdict

from sigma_repair_agent.evalset.model import ROOT


def main() -> int:
    asked: dict[tuple[str, str], list[dict]] = defaultdict(list)  # type: ignore[type-arg]
    for path in sorted((ROOT / "reports" / "llm").glob("*.dev.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            asked[record["model"], record["key"]].append(record)
    again: dict[str, int] = defaultdict(int)
    changed: dict[str, int] = defaultdict(int)
    for (model, _), records in asked.items():
        if len({r["seconds"] for r in records}) < 2:
            continue
        again[model] += 1
        answers = {json.dumps([r["text"], r.get("tool_calls") or []]) for r in records}
        changed[model] += len(answers) > 1
    for model in sorted(again):
        print(f"{model}: 다시 물은 같은 요청 {again[model]}개, 답이 달라진 것 {changed[model]}개")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
