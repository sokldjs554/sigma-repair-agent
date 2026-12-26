"""평가셋을 만들어 목록과 해시를 쓴다.

    uv run python -m sigma_repair_agent.data.fetch sigma argfuscator
    uv run python scripts/build_evalset.py            # 변형 로그를 만들고 커밋된 목록과 비교
    uv run python scripts/build_evalset.py --write    # 목록과 해시를 새로 쓴다

`--write` 없이 돌리면 커밋된 목록과 다를 때 실패한다. 평가셋을 바꾸는 것은 따로 드러나는
결정이어야 하기 때문이다.
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

from sigma_repair_agent.data.manifest import GitSource, load_manifest, sha256_of
from sigma_repair_agent.evalset.build import build
from sigma_repair_agent.evalset.model import (
    DEFAULT_FILES,
    DEFAULT_LOCK,
    DEFAULT_MANIFEST,
    ROOT,
    digest,
    dumps,
)
from sigma_repair_agent.variants.catalog import Catalog
from sigma_repair_agent.variants.mutations import (
    ORDER_EVIDENCE_FILE,
    Context,
    load_order_evidence,
    order_pairs,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sigma", type=Path, default=ROOT / "data/cache/sigma")
    parser.add_argument("--models", type=Path, default=ROOT / "data/cache/argfuscator/models")
    parser.add_argument("--out", type=Path, default=DEFAULT_FILES)
    parser.add_argument("--write", action="store_true", help="목록과 해시를 새로 쓴다")
    args = parser.parse_args()

    manifest = load_manifest(ROOT / "data/sources.yml")
    pinned = {}
    for name in ("sigma", "argfuscator"):
        source = manifest.get(name)
        assert isinstance(source, GitSource)
        pinned[name] = source.commit
    pinned["option_order"] = sha256_of(ORDER_EVIDENCE_FILE)
    ctx = Context(Catalog.load(args.models), order_pairs(load_order_evidence()))
    evalset = build(args.sigma, ctx, args.out, pinned)
    text = dumps(evalset)

    by_split = Counter(item.split for item in evalset.items)
    print(f"문항 {len(evalset.items)}개 (연습용 {by_split['dev']}, 시험용 {by_split['eval']})")
    print(f"제외 {len(evalset.excluded)}개")
    for kind in evalset.dev_kinds + evalset.held_out_kinds:
        rounds = [r for item in evalset.items for r in item.rounds if r.kind == kind]
        scoring = sum(len(r.scoring) for r in rounds)
        print(f"  {kind:13s} 회차 {len(rounds):4d}  채점용 로그 {scoring:4d}")
    print(f"sha256 {digest(text)}")

    if args.write:
        DEFAULT_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_MANIFEST.write_text(text, encoding="utf-8")
        DEFAULT_LOCK.write_text(digest(text) + "\n", encoding="utf-8")
        return 0
    if not DEFAULT_MANIFEST.exists() or DEFAULT_MANIFEST.read_text(encoding="utf-8") != text:
        print("커밋된 목록과 다르다. 의도한 변경이면 --write로 다시 쓴다.", file=sys.stderr)
        return 1
    print("커밋된 목록과 같다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
