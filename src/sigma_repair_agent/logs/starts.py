"""걸린 이벤트를 프로세스 실행 단위로 센다.

Windows는 프로세스 생성을 Security 4688과 Sysmon 1에 따로 남긴다. 둘 다 켜진 로그에서는 실행 한
번이 이벤트 두 건이라, 이벤트로 세면 사람이 볼 건수가 부풀려진다. 프로세스 번호와 실행 파일이
같고 시각이 `WINDOW_S`초 안이면 같은 실행으로 본다. 짝이 분명하지 않으면 따로 센다.
"""

import json
import sqlite3
from collections import defaultdict
from collections.abc import Collection
from datetime import datetime
from pathlib import Path
from typing import Any

WINDOW_S = 2.0
_QUERY = (
    "SELECT id, ts, data FROM event WHERE channel = ? AND event_id = ?"
    " AND (? IS NULL OR id IN (SELECT value FROM json_each(?))) ORDER BY id"
)
_SYSMON = ("Microsoft-Windows-Sysmon/Operational", 1)
_SECURITY = ("Security", 4688)


def _key(number: Any, image: Any) -> tuple[int, str] | None:
    try:
        return int(str(number), 0), str(image).lower()
    except ValueError:
        return None


def _seconds(ts: str | None) -> float | None:
    try:
        return datetime.fromisoformat(ts or "").timestamp()
    except ValueError:
        return None


def logged_twice(store: Path, rows: Collection[int] | None = None) -> frozenset[int]:
    """`rows` 가운데, 같은 실행의 Sysmon 1도 `rows`에 있는 Security 4688의 행 번호.

    `rows`를 주지 않으면 저장소의 모든 이벤트를 본다. Sysmon 이벤트 하나는 4688 하나하고만 짝짓는다.
    """
    wanted = None if rows is None else json.dumps(sorted(rows))
    twice = set()
    with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
        security = db.execute(_QUERY, (*_SECURITY, wanted, wanted)).fetchall()
        if not security:
            return frozenset()
        sysmon: dict[tuple[int, str], list[float]] = defaultdict(list)
        for _, ts, data in db.execute(_QUERY, (*_SYSMON, wanted, wanted)):
            fields = json.loads(data)
            key, at = _key(fields.get("ProcessId"), fields.get("Image")), _seconds(ts)
            if key is not None and at is not None:
                sysmon[key].append(at)
        for row, ts, data in security:
            fields = json.loads(data)
            key, at = _key(fields.get("NewProcessId"), fields.get("NewProcessName")), _seconds(ts)
            if key is None or at is None or not sysmon.get(key):
                continue
            nearest = min(sysmon[key], key=lambda other: abs(other - at))
            if abs(nearest - at) <= WINDOW_S:
                sysmon[key].remove(nearest)
                twice.add(row)
    return frozenset(twice)


def count_starts(store: Path, rows: Collection[int]) -> int:
    """걸린 이벤트들이 실제로 몇 번의 실행인지. 프로세스 생성이 아닌 이벤트는 한 건씩 센다."""
    return len(rows) - len(logged_twice(store, rows)) if rows else 0
