"""평가셋을 만든다. 같은 입력이면 항상 같은 평가셋이 나온다.

문항 하나는 SigmaHQ의 프로세스 생성 룰 하나와 그 룰에 딸린 공격 샘플 하나다. 샘플에서
그 룰에 걸린 이벤트를 변형해 회차별 로그를 만든다.
"""

import hashlib
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sigma_repair_agent.data.manifest import sha256_of
from sigma_repair_agent.evalset.model import Evalset, Instance, Item, Round, instance_file
from sigma_repair_agent.logs.events import normalize
from sigma_repair_agent.logs.store import build_store
from sigma_repair_agent.sigma.runner import Status, run_rule
from sigma_repair_agent.variants.mutations import KINDS, Candidate, Context, candidates
from sigma_repair_agent.variants.xmllog import NotRepresentable, read_raw_records, write_checked

VERSION = "1"
# 예전 프로젝트 이름이 들어 있다. 바꾸면 고른 변형이 달라지므로 그대로 둔다.
SEED = "ruleproof-evalset-1"
RULE_DIRS = ("rules/windows", "rules-emerging-threats", "rules-threat-hunting")
# 연습용 문항에는 앞의 종류만 나온다. 뒤의 종류는 시험용 문항에서 처음 나온다.
# 결과를 보기 전에 정했다. 양쪽에 "실행 파일 쪽을 바꾸는 것"과 "인자 쪽을 바꾸는 것"이
# 하나씩 들어가게 나눴다.
DEV_KINDS = ("rename", "option_char", "option_short")
HELD_OUT_KINDS = ("relocate", "arg_path", "option_order")
RECENT_FROM = "2026-01-01"
SCORING_PER_ROUND = 2
_TECHNIQUE = re.compile(r"attack\.(t\d{4})(?:\.\d{3})?$")


@dataclass(frozen=True)
class Source:
    id: str
    title: str
    rule: str
    rule_sha256: str
    sample: str
    sample_sha256: str
    techniques: tuple[str, ...]  # 상위 기법(T1059)까지만
    date: str

    @property
    def recent(self) -> bool:
        return self.date >= RECENT_FROM


def discover(sigma: Path) -> list[Source]:
    """프로세스 생성 룰 가운데 EVTX 공격 샘플이 딸린 것."""
    rules: dict[str, tuple[Path, dict[str, Any]]] = {}
    for rule_dir in RULE_DIRS:
        for path in sorted((sigma / rule_dir).rglob("*.yml")):
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
            rules[str(rule["id"])] = (path, rule)
    found: dict[str, Source] = {}
    for info_path in sorted((sigma / "regression_data").rglob("info.yml")):
        info = yaml.safe_load(info_path.read_text(encoding="utf-8"))
        rule_id = str(info["rule_metadata"][0]["id"])
        if rule_id not in rules or rule_id in found:
            continue
        path, rule = rules[rule_id]
        if (rule.get("logsource") or {}).get("category") != "process_creation":
            continue
        samples = [t for t in info.get("regression_tests_info") or [] if t.get("type") == "evtx"]
        if not samples:
            continue
        sample = sigma / samples[0]["path"]
        techniques = sorted(
            {m.group(1).upper() for t in rule.get("tags") or [] if (m := _TECHNIQUE.match(t))}
        )
        found[rule_id] = Source(
            id=rule_id,
            title=str(rule["title"]),
            rule=path.relative_to(sigma).as_posix(),
            rule_sha256=sha256_of(path),
            sample=sample.relative_to(sigma).as_posix(),
            sample_sha256=sha256_of(sample),
            techniques=tuple(techniques),
            date=str(rule.get("date")),
        )
    return sorted(found.values(), key=lambda s: s.id)


def split_sources(sources: Sequence[Source], commands: Mapping[str, str]) -> dict[str, str]:
    """공격 기법, 샘플 파일, 명령 가운데 하나라도 같은 문항은 같은 쪽에 둔다.

    그렇게 이어진 묶음을 구해, 가장 큰 묶음과 2026년 이후 룰이 든 묶음은 시험용, 나머지는
    연습용으로 한다. 고를 여지가 없는 규칙이라 뽑기에 따라 결과가 달라지지 않는다.
    `commands`는 문항 id → 대상 이벤트의 명령 해시다.
    """
    parent: dict[str, str] = {}

    def find(node: str) -> str:
        while parent.setdefault(node, node) != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for source in sources:
        root = find("rule:" + source.id)
        links = ["technique:" + t for t in source.techniques]
        links += ["sample:" + source.sample_sha256, "command:" + commands[source.id]]
        for link in links:
            parent[find(link)] = root
            root = find(root)
    groups: dict[str, list[Source]] = defaultdict(list)
    for source in sources:
        groups[find("rule:" + source.id)].append(source)
    largest = max(groups.values(), key=lambda g: (len(g), g[0].id))
    out: dict[str, str] = {}
    for group in groups.values():
        side = "eval" if group is largest or any(s.recent for s in group) else "dev"
        for source in group:
            out[source.id] = side
    return out


def _rank(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def choose(sample: str, kind: str, options: Sequence[str], pools: Mapping[str, str]) -> list[str]:
    """한 종류의 변형 후보에서 수정용 하나와 채점용 몇 개를 고른다. 첫 번째가 수정용이다.

    순서는 샘플과 종류로만 정해지는 해시로 매긴다. 문항이 아니라 샘플로 정하는 것은, 같은
    샘플을 쓰는 룰이 둘일 때 한쪽에 보여 준 로그가 다른 쪽의 채점용이 되지 않게 하기 위해서다.
    값을 나눠 쓰는 종류는 수정용과 채점용을 서로 다른 묶음에서 뽑는다.
    """
    ordered = sorted(options, key=lambda option: _rank(SEED, sample, kind, option))
    if any(pools.get(option) for option in ordered):
        repair = [o for o in ordered if pools.get(o) == "repair"][:1]
        scoring = [o for o in ordered if pools.get(o) == "scoring"][:SCORING_PER_ROUND]
        return repair + scoring if repair else []
    return ordered[: 1 + SCORING_PER_ROUND]


def command_digest(records: Sequence[Mapping[str, Any]], indexes: Sequence[int]) -> str:
    """대상 이벤트의 실행 파일과 명령줄. 대소문자와 앞뒤 공백의 차이는 같은 명령으로 본다."""
    parts = []
    for index in indexes:
        fields = normalize(records[index]).fields
        parts.append(fields.get("Image", "").lower())
        parts.append(" ".join(fields.get("CommandLine", "").lower().split()))
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def _record_ids(records: Sequence[Mapping[str, Any]]) -> list[int | None]:
    return [normalize(record).record_id for record in records]


def _edits(
    records: Sequence[Mapping[str, Any]],
    targets: Sequence[int],
    chosen: Mapping[int, Candidate],
) -> dict[int, dict[str, str]]:
    """바꿀 필드를 레코드 순번별로 모은다. 대상 프로세스의 자식 이벤트에 적힌 부모 경로도
    같이 맞춘다."""
    edits: dict[int, dict[str, str]] = {index: dict(chosen[index].changes) for index in targets}
    events = [normalize(record) for record in records]
    for index in targets:
        changes = edits[index]
        if "Image" not in changes:
            continue
        guid = events[index].fields.get("ProcessGuid")
        for other, event in enumerate(events):
            if other in edits or not guid or event.fields.get("ParentProcessGuid") != guid:
                continue
            child: dict[str, str] = {}
            if "ParentImage" in event.fields:
                child["ParentImage"] = changes["Image"]
            if "CommandLine" in changes and "ParentCommandLine" in event.fields:
                child["ParentCommandLine"] = changes["CommandLine"]
            if child:
                edits[other] = child
    return edits


def plan_rounds(
    source: Source,
    split: str,
    records: Sequence[Mapping[str, Any]],
    targets: Sequence[int],
    ctx: Context,
    out_dir: Path,
) -> tuple[Round, ...]:
    """문항 하나의 회차를 정하고 변형 로그를 쓴다."""
    events = [normalize(record) for record in records]
    kinds = DEV_KINDS if split == "dev" else DEV_KINDS + HELD_OUT_KINDS
    rounds: list[Round] = []
    for kind in kinds:
        per_target = [
            {c.param: c for c in candidates(kind, events[index].fields, ctx)} for index in targets
        ]
        shared = set(per_target[0]).intersection(*per_target[1:])
        pools = {param: per_target[0][param].pool for param in shared}
        picked = choose(source.sample_sha256, kind, sorted(shared), pools)
        instances: list[Instance] = []
        seen: set[str] = set()
        for position, param in enumerate(picked):
            role, index = ("repair", 0) if position == 0 else ("scoring", position - 1)
            chosen = {t: per_target[n][param] for n, t in enumerate(targets)}
            marker = "variant:" + _rank(source.sample_sha256, kind, param)[:16]
            path = out_dir / instance_file(source.id, kind, role, index)
            write_checked(path, list(records), _edits(records, targets, chosen), marker)
            digest = sha256_of(path)
            if digest in seen:
                path.unlink()
                continue
            seen.add(digest)
            instances.append(Instance(param, digest))
        if instances:
            rounds.append(Round(kind, instances[0], tuple(instances[1:])))
    # 회차 순서도 문항마다 고정된 해시로 정한다.
    rounds.sort(key=lambda r: _rank(SEED, source.id, "round", r.kind))
    return tuple(rounds)


def find_targets(sources: Sequence[Source], sigma: Path, work: Path) -> dict[str, list[int]]:
    """원본 샘플에서 각 문항의 룰에 걸린 이벤트의 레코드 번호."""
    store = work / "originals.sqlite"
    store.unlink(missing_ok=True)
    # 내용이 같은 샘플을 두 룰이 쓰기도 한다. 한 번만 넣어야 걸린 이벤트가 두 번 세어지지 않는다.
    unique = {s.sample_sha256: sigma / s.sample for s in sources}
    build_store(unique.values(), store, name="evalset-originals")
    out: dict[str, list[int]] = {}
    for source in sources:
        result = run_rule((sigma / source.rule).read_text(encoding="utf-8"), store)
        if result.status is not Status.OK:
            out[source.id] = []
            continue
        out[source.id] = sorted(
            {
                m.record_id
                for m in result.matches
                if m.file_sha256 == source.sample_sha256 and m.record_id is not None
            }
        )
    return out


def build(sigma: Path, ctx: Context, out_dir: Path, sources_info: dict[str, str]) -> Evalset:
    out_dir.mkdir(parents=True, exist_ok=True)
    for stale in out_dir.glob("*.xml"):
        stale.unlink()
    targets = find_targets(discover(sigma), sigma, out_dir)
    sources: list[Source] = []
    loaded: dict[str, tuple[list[dict[str, Any]], list[int]]] = {}
    excluded: list[tuple[str, str]] = []
    for source in discover(sigma):
        records = list(read_raw_records(sigma / source.sample))
        ids = _record_ids(records)
        wanted = targets[source.id]
        indexes = [ids.index(record_id) for record_id in wanted if ids.count(record_id) == 1]
        if not wanted or len(indexes) != len(wanted):
            excluded.append((source.id, "원본 샘플에서 룰에 걸린 이벤트를 특정하지 못했다"))
            continue
        sources.append(source)
        loaded[source.id] = (records, indexes)
    commands = {s.id: command_digest(*loaded[s.id]) for s in sources}
    sides = split_sources(sources, commands)
    items: list[Item] = []
    for source in sources:
        records, indexes = loaded[source.id]
        wanted = targets[source.id]
        try:
            rounds = plan_rounds(source, sides[source.id], records, indexes, ctx, out_dir)
        except NotRepresentable as exc:
            excluded.append((source.id, f"샘플을 XML로 옮기면 내용이 달라진다: {exc}"))
            for partial in out_dir.glob(f"{source.id}.*.xml"):
                partial.unlink()
            continue
        items.append(
            Item(
                id=source.id,
                title=source.title,
                rule=source.rule,
                rule_sha256=source.rule_sha256,
                sample=source.sample,
                sample_sha256=source.sample_sha256,
                split=sides[source.id],
                techniques=source.techniques,
                date=source.date,
                recent=source.recent,
                targets=tuple(wanted),
                command_sha256=commands[source.id],
                rounds=rounds,
            )
        )
    return Evalset(
        version=VERSION,
        seed=SEED,
        sources=sources_info,
        dev_kinds=DEV_KINDS,
        held_out_kinds=HELD_OUT_KINDS,
        items=tuple(items),
        excluded=tuple(excluded),
    )


__all__ = ["DEV_KINDS", "HELD_OUT_KINDS", "KINDS", "build", "discover", "split_sources"]
