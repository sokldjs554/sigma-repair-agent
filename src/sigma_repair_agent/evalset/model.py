"""평가셋의 모양과, 커밋된 값과 같은지 확인하는 부분.

저장소에는 목록(`manifest.json`)과 그 해시(`evalset.sha256`)만 둔다. 변형 로그는 목록의
해시와 맞는지 확인한 뒤에만 쓴다. 하나라도 다르면 평가를 돌리지 않는다.
"""

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from sigma_repair_agent.data.manifest import sha256_of

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MANIFEST = ROOT / "data" / "evalset" / "manifest.json"
DEFAULT_LOCK = ROOT / "data" / "evalset" / "evalset.sha256"
DEFAULT_FILES = ROOT / "data" / "cache" / "evalset"


class EvalsetMismatch(RuntimeError):
    """평가셋이 커밋된 값과 다르다."""


@dataclass(frozen=True)
class Instance:
    param: str
    sha256: str


@dataclass(frozen=True)
class Round:
    kind: str
    repair: Instance  # 놓쳤을 때 수정 과정에 보여 주는 로그
    scoring: tuple[Instance, ...]  # 수정 과정에 보여 주지 않고 채점에만 쓰는 로그


@dataclass(frozen=True)
class Item:
    id: str  # Sigma 룰의 id
    title: str
    rule: str  # sigma 저장소 안의 경로
    rule_sha256: str
    sample: str
    sample_sha256: str
    split: str  # "dev"(연습용) 또는 "eval"(시험용)
    techniques: tuple[str, ...]
    date: str
    recent: bool
    targets: tuple[int, ...]  # 원본에서 이 룰에 걸린 이벤트의 레코드 번호
    command_sha256: str  # 그 이벤트들의 실행 파일과 명령줄. 같은 명령이 양쪽에 있는지 볼 때 쓴다
    rounds: tuple[Round, ...]


@dataclass(frozen=True)
class Evalset:
    version: str
    seed: str
    sources: dict[str, str]
    dev_kinds: tuple[str, ...]
    held_out_kinds: tuple[str, ...]
    items: tuple[Item, ...]
    excluded: tuple[tuple[str, str], ...]  # (룰 id, 뺀 이유)

    def split(self, name: str) -> tuple[Item, ...]:
        return tuple(item for item in self.items if item.split == name)


def instance_file(item_id: str, kind: str, role: str, index: int = 0) -> str:
    """변형 로그의 파일 이름. 이름만 보고 어느 문항의 무엇인지 알 수 있게 한다."""
    return f"{item_id}.{kind}.{role}{index}.xml"


def dumps(evalset: Evalset) -> str:
    """문항 하나를 한 줄로 쓴다. 줄 단위로 비교하기 쉽고 같은 내용이면 항상 같은 글자다."""
    head = {k: v for k, v in asdict(evalset).items() if k != "items"}
    lines = [json.dumps(asdict(item), ensure_ascii=False, sort_keys=True) for item in evalset.items]
    return (
        json.dumps(head, ensure_ascii=False, sort_keys=True)[:-1]
        + ', "items": [\n'
        + ",\n".join(lines)
        + "\n]}\n"
    )


def _item(raw: dict[str, Any]) -> Item:
    rounds = tuple(
        Round(
            r["kind"],
            Instance(**r["repair"]),
            tuple(Instance(**s) for s in r["scoring"]),
        )
        for r in raw["rounds"]
    )
    return Item(
        **{
            **raw,
            "techniques": tuple(raw["techniques"]),
            "targets": tuple(raw["targets"]),
            "rounds": rounds,
        }
    )


def loads(text: str) -> Evalset:
    raw = json.loads(text)
    return Evalset(
        version=raw["version"],
        seed=raw["seed"],
        sources=raw["sources"],
        dev_kinds=tuple(raw["dev_kinds"]),
        held_out_kinds=tuple(raw["held_out_kinds"]),
        items=tuple(_item(i) for i in raw["items"]),
        excluded=tuple((e[0], e[1]) for e in raw["excluded"]),
    )


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load(manifest: Path = DEFAULT_MANIFEST, lock: Path = DEFAULT_LOCK) -> Evalset:
    """목록을 읽는다. 해시가 고정된 값과 다르면 읽지 않는다."""
    text = manifest.read_text(encoding="utf-8")
    pinned = lock.read_text(encoding="utf-8").split()[0]
    actual = digest(text)
    if actual != pinned:
        raise EvalsetMismatch(f"manifest sha256 {actual} != pinned {pinned}")
    return loads(text)


def verify_files(evalset: Evalset, files: Path = DEFAULT_FILES) -> int:
    """만들어 둔 변형 로그가 목록과 같은지 본다. 확인한 파일 수를 돌려준다."""
    problems: list[str] = []
    checked = 0
    for item in evalset.items:
        for rnd in item.rounds:
            instances = [("repair", 0, rnd.repair)]
            instances += [("scoring", i, s) for i, s in enumerate(rnd.scoring)]
            for role, index, instance in instances:
                path = files / instance_file(item.id, rnd.kind, role, index)
                checked += 1
                if not path.is_file():
                    problems.append(f"missing {path.name}")
                elif sha256_of(path) != instance.sha256:
                    problems.append(f"changed {path.name}")
    if problems:
        shown = "; ".join(problems[:5])
        raise EvalsetMismatch(f"{len(problems)} of {checked} variant logs differ: {shown}")
    return checked
