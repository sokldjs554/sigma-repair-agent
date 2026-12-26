"""평가셋이 커밋된 값과 같은지, 정답이 새는 길이 없는지 확인한다.

uv run python scripts/check_evalset.py          # 목록만
uv run python scripts/check_evalset.py --files  # 만들어 둔 변형 로그까지
"""

import argparse
import sys

from sigma_repair_agent.evalset.leakcheck import check
from sigma_repair_agent.evalset.model import EvalsetMismatch, load, verify_files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--files", action="store_true", help="변형 로그의 해시도 확인한다")
    args = parser.parse_args()
    try:
        evalset = load()
        if args.files:
            print(f"변형 로그 {verify_files(evalset)}개가 목록과 같다")
    except EvalsetMismatch as exc:
        print(f"평가셋이 고정된 값과 다르다: {exc}", file=sys.stderr)
        return 1
    problems = check(evalset)
    for problem in problems:
        print(f"누수: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"문항 {len(evalset.items)}개, 누수 없음")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
