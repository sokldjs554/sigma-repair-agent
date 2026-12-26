"""옵션 순서를 바꿔도 된다는 근거를 모아 `variants/option_order.yml`을 만든다.

근거는 두 가지다.
  1. 관측: 공개된 공격 시험 명령(Atomic Red Team)에서 같은 실행 파일, 같은 동사 아래 두
     옵션이 두 순서로 모두 쓰였다. 명령은 실행하지 않고 글자만 읽는다.
  2. 실행: PowerShell의 시작 옵션을 두 순서로 직접 실행해 같은 결과가 나오는지 본다.
     실행하는 명령은 `Write-Output ok` 하나다.

    uv run python scripts/build_order_evidence.py --pwsh /path/to/pwsh
"""

import argparse
import re
import subprocess
from collections import defaultdict
from itertools import combinations
from pathlib import Path

import yaml

from sigma_repair_agent.data.manifest import GitSource, load_manifest
from sigma_repair_agent.variants.catalog import Catalog
from sigma_repair_agent.variants.cmdline import split_commands, tokenize
from sigma_repair_agent.variants.mutations import ORDER_EVIDENCE_FILE, order_units

ROOT = Path(__file__).resolve().parents[1]
SEGMENT = re.compile(r"&&|\|\||[&|;]")
# 시작 옵션과 시험에 쓸 값. 창을 띄우거나 끝나지 않는 옵션(-NoExit)은 넣지 않는다.
POWERSHELL_OPTIONS = [
    ("-NoProfile", None),
    ("-NonInteractive", None),
    ("-Non", None),
    ("-NoLogo", None),
    ("-ExecutionPolicy", "Bypass"),
    ("-WindowStyle", "Hidden"),
    ("-W", "Hidden"),
    ("-InputFormat", "Text"),
    ("-OutputFormat", "Text"),
]
SAME_OPTION = [{"non", "noninteractive"}, {"w", "windowstyle"}]


def observed(atomics: Path, catalog: Catalog) -> dict[tuple[str, str], dict[tuple[str, str], str]]:
    """(실행 파일, 동사) → {(앞 옵션, 뒤 옵션): 처음 본 시험}."""
    seen: dict[tuple[str, str], dict[tuple[str, str], str]] = defaultdict(dict)
    for path in sorted(atomics.glob("T*/T*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for number, test in enumerate(data.get("atomic_tests") or [], start=1):
            if "windows" not in (test.get("supported_platforms") or []):
                continue
            reference = f"{data.get('attack_technique')} #{number}"
            executor = test.get("executor") or {}
            for key in ("command", "cleanup_command"):
                for line in str(executor.get(key) or "").splitlines():
                    for segment in SEGMENT.split(line):
                        tokens = tokenize(segment)
                        if not tokens:
                            continue
                        for command in split_commands(tokens[0].bare, segment):
                            # 목록에 있는 실행 파일만 본다. PowerShell 구문이 명령으로 잘못
                            # 읽히는 것을 막고, 시작 옵션은 아래에서 직접 실행해 확인한다.
                            model = catalog.get(command.exe)
                            if model is None or command.exe == "powershell":
                                continue
                            grouped = order_units(command, model)
                            if grouped is None:
                                continue
                            for a, b in combinations(grouped.names, 2):
                                seen[(command.exe, grouped.verb)].setdefault((a, b), reference)
    return seen


def executed(pwsh: Path, catalog: Catalog) -> tuple[str, list[dict[str, object]]]:
    model = catalog.get("powershell")
    assert model is not None

    def run(args: list[str]) -> bool:
        result = subprocess.run(
            [str(pwsh), *args, "-Command", "Write-Output ok"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return result.returncode == 0 and result.stdout.strip() == "ok"

    def canonical(spelling: str) -> str:
        parameter = model.resolve(spelling.lstrip("-"))
        assert parameter is not None, spelling
        return parameter.canonical

    version = subprocess.run(
        [str(pwsh), "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout.strip()
    pairs: list[dict[str, object]] = []
    for (a, a_value), (b, b_value) in combinations(POWERSHELL_OPTIONS, 2):
        names = {canonical(a), canonical(b)}
        if len(names) < 2 or names in SAME_OPTION:
            continue
        first = [a, *([a_value] if a_value else []), b, *([b_value] if b_value else [])]
        second = [b, *([b_value] if b_value else []), a, *([a_value] if a_value else [])]
        if run(first) and run(second):
            pairs.append({"options": sorted(names), "seen": ["실행", "실행"]})
    return version, sorted(pairs, key=lambda p: p["options"])  # type: ignore[arg-type,return-value]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--atomics", type=Path, default=ROOT / "data/cache/atomic-red-team/atomics")
    parser.add_argument("--models", type=Path, default=ROOT / "data/cache/argfuscator/models")
    parser.add_argument("--pwsh", type=Path, help="없으면 실행 근거는 기존 파일의 것을 그대로 둔다")
    parser.add_argument("--out", type=Path, default=ORDER_EVIDENCE_FILE)
    args = parser.parse_args()

    manifest = load_manifest(ROOT / "data/sources.yml")
    catalog = Catalog.load(args.models)
    entries: list[dict[str, object]] = []
    for (exe, verb), orders in sorted(observed(args.atomics, catalog).items()):
        both = sorted({tuple(sorted(p)) for p in orders if (p[1], p[0]) in orders})
        if both:
            entries.append(
                {
                    "exe": exe,
                    "verb": verb,
                    "basis": "observed",
                    "pairs": [
                        {"options": list(p), "seen": [orders[(p[0], p[1])], orders[(p[1], p[0])]]}
                        for p in both
                    ],
                }
            )
    previous = yaml.safe_load(args.out.read_text(encoding="utf-8")) if args.out.exists() else {}
    sources: dict[str, object] = {}
    for name in ("atomic-red-team", "argfuscator"):
        source = manifest.get(name)
        assert isinstance(source, GitSource)
        sources[name] = {"commit": source.commit, "license": source.license}
    if args.pwsh:
        version, pairs = executed(args.pwsh, catalog)
        sources["pwsh"] = {"version": version, "platform": "Linux"}
        entries.append({"exe": "powershell", "verb": "", "basis": "executed", "pairs": pairs})
    else:
        sources["pwsh"] = (previous.get("sources") or {}).get("pwsh")
        entries += [e for e in previous.get("entries") or [] if e.get("basis") == "executed"]

    header = (
        "# 생성 파일이다. 손으로 고치지 않는다: uv run python scripts/build_order_evidence.py\n"
        "# 옵션 쌍마다 두 순서가 모두 확인된 것만 적는다. observed는 공개 시험 명령에서 두 순서가\n"
        "# 모두 쓰인 것(seen은 각 순서를 처음 본 시험), executed는 직접 실행해 확인한 것이다.\n"
    )
    body = yaml.safe_dump(
        {"sources": sources, "entries": entries}, allow_unicode=True, sort_keys=False, width=100
    )
    args.out.write_text(header + body, encoding="utf-8")
    total = sum(len(e["pairs"]) for e in entries)  # type: ignore[arg-type]
    print(f"{len(entries)} entries, {total} pairs -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
