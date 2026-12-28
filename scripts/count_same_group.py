"""파일 이름 변경·위치 변경 회차에서, OriginalFileName을 Image와 같은 묶음에 넣은 답을 센다.

    uv run python scripts/count_same_group.py

`docs/repair.md`의 "또는을 그리고로 쓴 것"에 적은 수를 다시 세는 데 쓴다. 저장된 응답만 읽는다.
"""

import json
import re
from collections import defaultdict

import yaml

from sigma_repair_agent.evalset.model import ROOT


def same_map(node) -> bool:
    """한 묶음(dict) 안에 Image 조건과 OriginalFileName 조건이 함께 있는가."""
    if isinstance(node, dict):
        fields = {str(key).split("|")[0] for key in node}
        if {"Image", "OriginalFileName"} <= fields:
            return True
        return any(same_map(value) for value in node.values())
    if isinstance(node, list):
        return any(same_map(value) for value in node)
    return False


for name in ("plain_rag.qwen3-14b", "plain_rag.phi-4"):
    report = json.loads(
        (ROOT / "reports" / "runs" / f"{name}.dev.json").read_text(encoding="utf-8")
    )
    answers = defaultdict(list)
    for line in (ROOT / "reports" / "llm" / f"{name}.dev.jsonl").open(encoding="utf-8"):
        row = json.loads(line)
        answers[row["rule_id"]].append(row["text"])
    total = still = together = unreadable = 0
    for item_id, item in report["items"].items():
        missed = [r for r in item["rounds"] if not r["first_hit"]]
        if len(answers[item_id]) != len(missed):
            continue
        for index, rnd in enumerate(missed):
            if rnd["kind"] not in ("rename", "relocate") or not rnd["attempts"]:
                continue
            total += 1
            a = rnd["attempts"][-1]
            if "여전히" not in (a["reason"] or ""):
                continue
            still += 1
            match = re.search(r"```yaml\n(.*?)```", answers[item_id][index], flags=re.S)
            try:
                doc = yaml.safe_load(match.group(1)) if match else None
            except yaml.YAMLError:
                doc = None
            if not isinstance(doc, dict) or "detection" not in doc:
                unreadable += 1
            elif same_map(doc["detection"]):
                together += 1
    print(
        name,
        "| 이름·위치 변경으로 놓친 회차(답이 있는 것)",
        total,
        "| 여전히 놓침",
        still,
        "| 그중 Image와 OriginalFileName을 한 묶음에",
        together,
        "| 읽지 못함",
        unreadable,
    )
