"""저장된 모델 응답으로 LLM 실행을 다시 돌려, 커밋된 결과와 같은지 확인한다.

    uv run python scripts/replay_stored.py

모델 서버 없이 돈다. `reports/runs/`에 있는 LLM 실행의 보고서마다 같은 조건으로 `run_method.py`를
`--check`로 부른다. 저장된 응답이 없는 요청이 나오거나 결과가 다르면 실패한다.
"""

import json
import subprocess
import sys

from sigma_repair_agent.evalset.model import ROOT

RUNS = ROOT / "reports" / "runs"
CACHE = ROOT / "data" / "cache"


def main() -> int:
    reports = sorted(RUNS.glob("*.dev.json"))
    done = 0
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        if not report.get("model"):
            continue  # LLM을 쓰지 않는 방식은 `make runs`가 따로 돌린다
        command = [
            sys.executable,
            str(ROOT / "scripts" / "run_method.py"),
            "--method",
            report["method"],
            "--model",
            report["model"]["name"],
            "--split",
            "dev",
            "--check",
            "--benign",
            f"win7={CACHE / 'stores' / 'win7.sqlite'}",
            f"win10={CACHE / 'stores' / 'win10.sqlite'}",
        ]
        if report.get("recordings_measured"):
            command += ["--recordings", str(CACHE / "recordings" / "process.sqlite")]
        if "prompt_version" in report:
            command += ["--prompt", str(report["prompt_version"])]
        if report["withheld"]:
            command += ["--withhold", *report["withheld"]]
        print(f"--- {path.name}", flush=True)
        if subprocess.run(command, check=False).returncode != 0:  # noqa: S603
            return 1
        done += 1
    print(f"저장된 응답으로 다시 돌린 실행 {done}개가 커밋된 결과와 같다")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
