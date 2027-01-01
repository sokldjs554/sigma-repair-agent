"""저장된 모델 응답으로 실행을 전부 다시 돌려, 커밋된 결과와 같은지 확인한다.

    uv run python scripts/replay_stored.py
    uv run python scripts/replay_stored.py --part 1/2   # 앞의 절반만
    uv run python scripts/replay_stored.py --split eval # 시험용의 저장된 결과를 확인만 한다

모델 서버 없이 돈다. `reports/runs/`에 있는 보고서마다 같은 조건으로 `run_method.py`를
`--check`로 부른다. 저장된 응답이 없는 요청이 나오거나 결과가 다르면 실패한다. 실행끼리는
서로 기대는 것이 없어서 CPU 수만큼 나란히 돌린다.
"""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from sigma_repair_agent.evalset.model import ROOT

RUNS = ROOT / "reports" / "runs"
CACHE = ROOT / "data" / "cache"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--part", default="1/1", help="나눠 돌릴 때 몇 번째 묶음인지. 예: 2/3")
    parser.add_argument("--split", default="dev", choices=["dev", "eval"])
    args = parser.parse_args()
    part, parts = map(int, args.part.split("/"))
    reports = sorted(RUNS.glob(f"*.{args.split}.json"))[part - 1 :: parts]
    commands: list[tuple[str, list[str]]] = []
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        command = [
            sys.executable,
            str(ROOT / "scripts" / "run_method.py"),
            "--method",
            report["method"],
            "--split",
            args.split,
            *(["--final"] if args.split == "eval" else []),
            "--check",
            "--jobs",
            "1",
            "--benign",
            f"win7={CACHE / 'stores' / 'win7.sqlite'}",
            f"win10={CACHE / 'stores' / 'win10.sqlite'}",
        ]
        command += ["--criteria", str(report.get("criteria", 1))]
        if "model" in report:
            command += ["--model", report["model"]["name"]]
        if report.get("recordings_measured"):
            command += ["--recordings", str(CACHE / "recordings" / "process.sqlite")]
        if "prompt_version" in report:
            command += ["--prompt", str(report["prompt_version"])]
        if report["withheld"]:
            command += ["--withhold", *report["withheld"]]
        commands.append((path.name, command))

    def replay(job: tuple[str, list[str]]) -> tuple[str, subprocess.CompletedProcess[str]]:
        name, command = job
        done = subprocess.run(command, check=False, capture_output=True, text=True)  # noqa: S603
        return name, done

    failed = []
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
        for name, done in pool.map(replay, commands):
            print(f"--- {name}\n{done.stdout}{done.stderr}", end="", flush=True)
            if done.returncode != 0:
                failed.append(name)
    if failed:
        print(f"커밋된 결과와 같지 않은 실행 {len(failed)}개: {', '.join(failed)}")
        return 1
    print(f"다시 돌린 실행 {len(commands)}개가 커밋된 결과와 같다")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
