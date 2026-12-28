"""명령줄 도구.

python -m sigma_repair_agent.cli ingest --name t1003 --out t1003.sqlite 로그파일...
python -m sigma_repair_agent.cli run 룰.yml t1003.sqlite [--record attack]
python -m sigma_repair_agent.cli mcp --logset win7=win7.sqlite [--logset 이름=저장소 ...]
"""

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from sigma_repair_agent.config import get_settings
from sigma_repair_agent.logs.readers import UnsupportedLogFormat
from sigma_repair_agent.logs.store import build_store, open_readonly, read_meta
from sigma_repair_agent.sigma.runner import Status, run_rule


def _ingest(args: argparse.Namespace) -> int:
    files: list[Path] = []
    for source in args.sources:
        files.extend(
            sorted(p for p in source.rglob("*") if p.is_file()) if source.is_dir() else [source]
        )
    try:
        summary = build_store(files, args.out, name=args.name)
    except (UnsupportedLogFormat, FileExistsError, ValueError) as exc:
        print(f"ingest failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({**dataclasses.asdict(summary), "path": str(summary.path)}, indent=2))
    return 0


def _run(args: argparse.Namespace) -> int:
    body = args.rule.read_text(encoding="utf-8")
    result = run_rule(body, args.store, timeout_s=args.timeout)
    out = dataclasses.asdict(result)
    out["match_count"] = result.match_count
    if not args.matches:
        out.pop("matches")
    if args.record:
        from sigma_repair_agent.db.connection import connect
        from sigma_repair_agent.db.ledger import record_logset, record_rule_version, record_run
        from sigma_repair_agent.db.migrate import migrate

        with open_readonly(args.store) as db:
            meta = read_meta(db)
        with connect(get_settings().database_url) as conn:
            migrate(conn)
            recorded = record_run(
                conn,
                record_rule_version(conn, body, origin=args.origin, result=result),
                record_logset(conn, meta, kind=args.record),
                result,
            )
            conn.commit()
        out["recorded"] = dataclasses.asdict(recorded)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    # 실행하지 못한 것을 성공처럼 끝내지 않는다.
    return 0 if result.status is Status.OK else 3


def _mcp(args: argparse.Namespace) -> int:
    import asyncio

    from sigma_repair_agent.repair.proposal import REPAIR_FIELDS
    from sigma_repair_agent.tools.base import LogSet, Scope
    from sigma_repair_agent.tools.mcp_server import serve

    logsets = {}
    for pair in args.logset:
        name, _, path = pair.partition("=")
        if not name or not Path(path).is_file():
            print(f"--logset은 이름=저장소 파일이어야 한다: {pair}", file=sys.stderr)
            return 2
        logsets[name] = LogSet(Path(path))
    asyncio.run(serve(Scope(logsets=logsets, fields=REPAIR_FIELDS)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sigma-repair-agent")
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="로그 파일을 읽어 이벤트 저장소를 만든다")
    ingest.add_argument("sources", nargs="+", type=Path, help="EVTX·XML 파일 또는 폴더")
    ingest.add_argument("--name", required=True)
    ingest.add_argument("--out", required=True, type=Path)
    ingest.set_defaults(func=_ingest)

    run = commands.add_parser("run", help="룰 하나를 이벤트 저장소에 돌린다")
    run.add_argument("rule", type=Path)
    run.add_argument("store", type=Path)
    run.add_argument("--timeout", type=float, default=60.0)
    run.add_argument("--matches", action="store_true", help="걸린 이벤트 목록도 출력")
    run.add_argument(
        "--record",
        choices=["attack", "benign", "synthetic", "upload"],
        help="결과를 DB에 남긴다. 값은 로그 묶음의 종류",
    )
    run.add_argument("--origin", choices=["sigmahq", "user", "agent", "test"], default="user")
    run.set_defaults(func=_run)

    mcp = commands.add_parser("mcp", help="읽기 전용 도구를 MCP 서버로 띄운다(표준 입출력)")
    mcp.add_argument("--logset", action="append", required=True, metavar="이름=저장소.sqlite")
    mcp.set_defaults(func=_mcp)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
