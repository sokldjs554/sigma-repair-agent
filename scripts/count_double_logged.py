"""정상 로그에 걸린 건수 가운데 같은 프로세스 실행이 두 번 세어진 것을 찾는다.

    uv run python scripts/count_double_logged.py

Windows의 프로세스 생성은 Security 4688과 Sysmon 1에 따로 남는다. 둘 다 켜진 로그에서는 실행 한 번이
이벤트 두 건이다. 같은 실행으로 보는 기준은 `sigma_repair_agent/logs/starts.py`에 있다.
"""

import os
import sqlite3
import sys
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_benign_cases import RULES, Event, human, noisy_repairs, repaired
from check_copied_values import BENIGN

from sigma_repair_agent.logs.starts import count_starts, logged_twice


def process_rows(store: Path) -> dict[Event, int]:
    """프로세스 생성 이벤트마다 저장소의 행 번호."""
    query = (
        "SELECT f.sha256, e.record_id, e.id FROM event e JOIN source_file f ON f.id = e.file_id"
        " WHERE (e.channel = 'Security' AND e.event_id = 4688)"
        " OR (e.channel = 'Microsoft-Windows-Sysmon/Operational' AND e.event_id = 1)"
    )
    with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
        return {(sha256, record): row for sha256, record, row in db.execute(query)}


def main() -> int:
    for name, store in BENIGN.items():
        with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as db:
            query = "SELECT count(*) FROM event WHERE channel = 'Security' AND event_id = 4688"
            (total,) = db.execute(query).fetchone()
        print(f"{name}: 4688 {total}건, 그중 Sysmon 1에도 있는 것 {len(logged_twice(store))}건")
    with Pool(os.cpu_count()) as pool:
        first = pool.map_async(human, [str(p) for p in sorted(RULES.rglob("*.yml"))], chunksize=8)
        second = pool.map_async(repaired, noisy_repairs(), chunksize=1)
        rows = [("룰", Path(p).stem, n, e) for group in first.get() for p, n, e in group]
        rows += [("수정안", Path(p).stem, n, e) for group in second.get() for p, _, n, e in group]
    ids = {name: process_rows(store) for name, store in BENIGN.items()}
    for source, rule, name, events in rows:
        starts = count_starts(BENIGN[name], [ids[name][event] for event in events])
        if starts != len(events):
            print(f"{source} {rule} {name}: 이벤트 {len(events)}건, 실행 {starts}번")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
