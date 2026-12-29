"""정상 로그에 걸린 건수 가운데 같은 프로세스 실행이 두 번 세어진 것을 찾는다.

    uv run python scripts/count_double_logged.py

Windows의 프로세스 생성은 Security 4688과 Sysmon 1에 따로 남는다. 둘 다 켜진 로그에서는 실행 한 번이
이벤트 두 건이다. 프로세스 번호와 실행 파일이 같고 시각이 2초 안이면 같은 실행으로 본다.
"""

import json
import os
import sqlite3
import sys
from collections import defaultdict
from datetime import datetime
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_benign_cases import RULES, Event, human, noisy_repairs, repaired
from check_copied_values import BENIGN

WINDOW_S = 2


def seconds(ts: str) -> float:
    return datetime.fromisoformat(ts[:26].rstrip("Z")).timestamp()


def pairs(store: Path) -> dict[Event, Event | None]:
    """Security 4688마다 같은 실행의 Sysmon 1. 없으면 None."""
    query = (
        "SELECT f.sha256, e.record_id, e.ts, e.data FROM event e "
        "JOIN source_file f ON f.id = e.file_id WHERE e.channel LIKE ? AND e.event_id = ?"
    )
    sysmon: dict[tuple[int, str], list[tuple[float, Event]]] = defaultdict(list)
    found: dict[Event, Event | None] = {}
    with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
        for sha, record, ts, data in db.execute(query, ("Microsoft-Windows-Sysmon%", 1)):
            fields = json.loads(data)
            key = int(fields["ProcessId"]), fields["Image"].lower()
            sysmon[key].append((seconds(ts), (sha, record)))
        for sha, record, ts, data in db.execute(query, ("Security", 4688)):
            fields = json.loads(data)
            key = int(fields["NewProcessId"], 16), fields["NewProcessName"].lower()
            near = [(abs(t - seconds(ts)), e) for t, e in sysmon[key]]
            close = [pair for pair in near if pair[0] <= WINDOW_S]
            found[sha, record] = min(close)[1] if close else None
    return found


def main() -> int:
    twins = {name: pairs(store) for name, store in BENIGN.items()}
    for name, found in twins.items():
        both = sum(map(bool, found.values()))
        print(f"{name}: 4688 {len(found)}건, 그중 Sysmon 1에도 있는 것 {both}건")
    with Pool(os.cpu_count()) as pool:
        first = pool.map_async(human, [str(p) for p in sorted(RULES.rglob("*.yml"))], chunksize=8)
        second = pool.map_async(repaired, noisy_repairs(), chunksize=1)
        rows = [("룰", Path(p).stem, n, e) for group in first.get() for p, n, e in group]
        rows += [("수정안", Path(p).stem, n, e) for group in second.get() for p, _, n, e in group]
    for source, rule, name, events in rows:
        twice = sum(twins[name].get(event) in events for event in events)
        if twice:
            print(f"{source} {rule} {name}: 이벤트 {len(events)}건, 실행 {len(events) - twice}번")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
