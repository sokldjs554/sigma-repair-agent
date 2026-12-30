"""고친 룰이 원래 룰이 찾던 말을 더는 가리지 않게 됐는지 이웃 기록으로 본다.

룰이 너무 넓어졌는지는 정상 로그에 관련된 기록이 있어야만 드러난다. 그래서 이웃 기록을 만든다.
원본 공격 이벤트의 명령줄에서 원래 룰이 찾던 말 하나(예: `/disable`)의 글자만 뜻 없는 글자로
바꾼 **합성 기록**이다. 원래 룰은 걸리지 않는데 고친 룰이 걸리면 그 조건을 잃은 것이다.

- 원래 룰과 원본 공격만 쓴다. 채점용 로그와 변형의 종류는 쓰지 않는다.
- 명령줄의 조건만 본다. 파일 이름이나 폴더의 조건은 변형에 맞춰 푸는 것이 옳을 수 있다.
- 바꿔도 원래 룰이 여전히 걸리는 말은 꼭 필요한 조건이 아니므로 세지 않는다.
"""

import json
import re
import shutil
import sqlite3
from collections.abc import Callable, Sequence
from pathlib import Path

import yaml

from sigma_repair_agent.logs.store import build_store
from sigma_repair_agent.repair.condition import split_groups
from sigma_repair_agent.repair.copied import _values
from sigma_repair_agent.sigma.runner import RunResult, Status, run_rule

Neighbour = tuple[str, Path]  # (바꾼 말, 이웃 기록의 저장소)


def searched_words(rule: str) -> list[str]:
    """룰의 찾는 쪽이 명령줄에서 찾는 말들. 정규식은 말로 떼어 낼 수 없어 뺀다."""
    detection = yaml.safe_load(rule)["detection"]
    values = _values(detection, split_groups(detection)[0])
    return [str(v) for key, v in values if key.split("|")[0] == "CommandLine" and "|re" not in key]


def blank(command: str, word: str) -> str:
    """`command`에 있는 `word`의 글자와 숫자를 모두 q로 바꾼다. 기호는 그대로 둔다."""
    pattern = re.escape(word.strip("*")).replace(r"\*", ".*").replace(r"\?", ".")
    # `windash`는 옵션 앞의 기호가 달라도 맞는다
    pattern = re.sub(r"^(?:\\-|/)", "[-/]", pattern)
    return re.sub(pattern, lambda m: re.sub(r"\w", "q", m[0]), command, flags=re.IGNORECASE)


def neighbours(rule: str, store: Path, work: Path) -> list[Neighbour]:
    """원본 공격의 저장소로 이웃 기록들을 만든다. 원래 룰이 걸리지 않게 된 것만 돌려준다."""
    with sqlite3.connect(store) as db:
        events = [(n, json.loads(text)) for n, text in db.execute("select id, data from event")]
    db.close()
    made: list[Neighbour] = []
    for word in dict.fromkeys(searched_words(rule)):
        changed = [
            (json.dumps({**data, "CommandLine": near}, ensure_ascii=False), number)
            for number, data in events
            if isinstance(before := data.get("CommandLine"), str)
            and (near := blank(before, word)) != before
        ]
        if not changed:
            continue  # 명령줄에 없는 말이다
        target = work / f"near{len(made)}.sqlite"
        shutil.copyfile(store, target)
        with sqlite3.connect(target) as db:
            db.executemany("update event set data = ? where id = ?", changed)
        db.close()
        result = run_rule(rule, target)
        if result.status is Status.OK and not result.matches:
            made.append((word, target))
        else:
            target.unlink()
    return made


def neighbours_of(rule: str, sample: Path, work: Path) -> list[Neighbour]:
    """원본 공격의 로그 파일로 이웃 기록들을 만든다."""
    store = work / "original.sqlite"
    build_store([sample], store, name="original")
    return neighbours(rule, store, work)


def lost_words(
    rule: str, near: Sequence[Neighbour], run: Callable[[str, Path], RunResult]
) -> tuple[str, ...]:
    """고친 룰이 더는 가리지 않는 말들."""
    return tuple(word for word, store in near if run(rule, store).matches)
