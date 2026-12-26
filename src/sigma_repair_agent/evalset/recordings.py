"""다른 사람이 따로 녹화한 공개 공격 로그(splunk/attack_data).

쓰임은 하나다. 원래 룰이 이 녹화에서 잡던 이벤트를 룰을 고친 뒤에도 잡는지 본다.
"하나로 고치고 다른 하나로 채점"에는 쓰지 않는다. 다른 녹화에서 룰이 안 걸렸을 때 그것이
놓친 것인지 애초에 다른 행위인지 가려 줄 정답이 없기 때문이다.

녹화는 수정 과정에 보여 주지 않는다. 받은 파일은 색인에 적힌 해시와 같을 때만 쓴다.
"""

import hashlib
import re
import urllib.parse
import urllib.request
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sigma_repair_agent.data.manifest import ChecksumMismatch, sha256_of
from sigma_repair_agent.sigma.runner import RunResult, Status

DATASETS = "datasets/attack_techniques"
LFS_HEAD = "version https://git-lfs.github.com/spec/v1"
MEDIA_URL = "https://media.githubusercontent.com/media/{repo}/{commit}/{path}"
# 프로세스 생성 이벤트: Sysmon 1번과 Security 4688번. Sysmon 녹화라고 적힌 파일에 둘이 섞여 있다.
# 번호만 보고 넉넉하게 고른다. 채널까지 맞는지는 룰을 돌릴 때 저장소가 가린다.
PROCESS_CREATION = re.compile(r"<EventID[^>]*>\s*(?:1|4688)\s*</EventID>")


@dataclass(frozen=True)
class Recording:
    path: str  # 색인 저장소 안의 경로. 같은 내용이 여러 곳에 있으면 이름순으로 첫 번째
    techniques: tuple[str, ...]  # 이 내용이 놓인 폴더의 공격 기법 번호
    sha256: str
    size: int


def _pointer(path: Path) -> tuple[str, int] | None:
    """Git LFS 포인터 파일에서 본문의 해시와 크기를 읽는다."""
    if not path.is_file() or path.stat().st_size > 1024:
        return None
    words = path.read_text(encoding="utf-8", errors="replace").split()
    if " ".join(words[:2]) != LFS_HEAD or "size" not in words:
        return None
    oid = next((w.removeprefix("oid:sha256:") for w in _pairs(words) if w.startswith("oid:")), "")
    size = words[words.index("size") + 1]
    if len(oid) != 64 or not size.isdigit():
        return None
    return oid, int(size)


def _pairs(words: list[str]) -> Iterator[str]:
    for key, value in zip(words[::2], words[1::2], strict=False):
        yield f"{key}:{value}"


def list_recordings(repo: Path) -> list[Recording]:
    """색인에서 Windows Sysmon 녹화를 찾는다. 설명 파일(yml)에 적힌 것만 센다."""
    found: dict[str, tuple[set[str], set[str], int]] = {}
    for described in sorted((repo / DATASETS).glob("*/*/*.yml")):
        try:
            doc = yaml.safe_load(described.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        datasets = doc.get("datasets") if isinstance(doc, dict) else None
        for dataset in datasets if isinstance(datasets, list) else []:
            if not isinstance(dataset, dict):
                continue
            source = str(dataset.get("source") or "").lower()
            if "windows-sysmon/operational" not in source:  # Linux용 Sysmon은 뺀다
                continue
            rel = str(dataset.get("path") or "").lstrip("/")
            parts = Path(rel).parts
            if len(parts) < 4 or "/".join(parts[:2]) != DATASETS or ".." in parts:
                continue
            pointer = _pointer(repo / rel)
            if pointer is None:
                continue
            paths, techniques, _ = found.setdefault(pointer[0], (set(), set(), pointer[1]))
            paths.add(rel)
            techniques.add(parts[2])
    return sorted(
        (
            Recording(min(paths), tuple(sorted(techniques)), sha256, size)
            for sha256, (paths, techniques, size) in found.items()
        ),
        key=lambda r: r.path,
    )


def closeness(item_techniques: Iterable[str], recording_techniques: Iterable[str]) -> str:
    """녹화가 문항과 얼마나 가까운 기법의 것인가.

    same   : 세부 기법까지 같다
    parent : 상위 기법이 같다 (T1059.001과 T1059.003)
    other  : 다른 기법의 녹화다. 그래도 원래 룰이 걸린 실제 이벤트이기는 하다
    """
    mine, theirs = set(item_techniques), set(recording_techniques)
    if mine & theirs:
        return "same"
    if {t.split(".")[0] for t in mine} & {t.split(".")[0] for t in theirs}:
        return "parent"
    return "other"


def cached(recording: Recording, cache: Path) -> Path:
    return cache / f"{recording.sha256}.log"


def _fetch_one(recording: Recording, repo: str, commit: str, cache: Path) -> Path:
    target = cached(recording, cache)
    if target.is_file() and sha256_of(target) == recording.sha256:
        return target
    url = MEDIA_URL.format(repo=repo, commit=commit, path=urllib.parse.quote(recording.path))
    partial = target.with_suffix(".part")
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=180) as resp, partial.open("wb") as fh:
        while chunk := resp.read(1 << 20):
            digest.update(chunk)
            fh.write(chunk)
    if digest.hexdigest() != recording.sha256:
        partial.unlink()
        raise ChecksumMismatch(f"{recording.path}: sha256 {digest.hexdigest()} != index")
    partial.rename(target)
    return target


def fetch(recordings: Iterable[Recording], repo_url: str, commit: str, cache: Path) -> list[Path]:
    """녹화 본문을 받는다. 색인의 해시와 다르면 버리고 실패한다."""
    repo = urllib.parse.urlparse(repo_url).path.strip("/")
    cache.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(lambda r: _fetch_one(r, repo, commit, cache), recordings))


def extract_process_events(source: Path, target: Path) -> int:
    """녹화에서 프로세스 생성 이벤트만 글자 그대로 옮겨 적는다. 옮긴 건수를 돌려준다.

    평가셋의 룰은 모두 프로세스 생성 룰이다. 나머지 이벤트(전체의 대부분)를 빼면 저장소
    하나에 녹화 전부를 담을 수 있다. 이벤트의 내용은 바꾸지 않는다.
    """
    kept = 0
    buffer = ""
    with (
        source.open(encoding="utf-8", errors="replace") as src,
        target.open("w", encoding="utf-8") as out,
    ):
        for line in src:
            buffer += line
            while (end := buffer.find("</Event>")) != -1:
                chunk, buffer = buffer[: end + 8], buffer[end + 8 :]
                start = chunk.find("<Event")
                if start != -1 and PROCESS_CREATION.search(chunk):
                    out.write(chunk[start:] + "\n")
                    kept += 1
    return kept


def withhold_from_dev(
    hits: dict[str, dict[str, int]], splits: dict[str, str]
) -> tuple[dict[str, dict[str, int]], int]:
    """시험용 문항의 룰이 걸린 녹화는 연습용 문항에서 쓰지 않는다.

    연습용 결과는 만드는 동안 들여다본다. 같은 녹화가 시험용의 채점에도 쓰이면, 그 녹화에
    맞춰 만드는 길이 생긴다. `hits`는 문항 → {녹화 해시: 걸린 이벤트 수}다.
    돌려주는 것은 걸러 낸 결과와, 연습용에서 뺀 쌍의 수다.
    """
    reserved = {sha for item, found in hits.items() if splits[item] == "eval" for sha in found}
    kept: dict[str, dict[str, int]] = {}
    withheld = 0
    for item, found in hits.items():
        if splits[item] == "eval":
            kept[item] = dict(found)
        else:
            kept[item] = {sha: n for sha, n in found.items() if sha not in reserved}
            withheld += len(found) - len(kept[item])
    return kept, withheld


class RecordingsMismatch(RuntimeError):
    """녹화 저장소가 보고서를 만들 때의 것과 다르다."""


@dataclass(frozen=True)
class Kept:
    """문항 하나와 녹화 하나. 원래 룰이 잡던 이벤트를 고친 룰도 잡는가."""

    sha256: str
    closeness: str
    events: int  # 원래 룰이 이 녹화에서 잡던 이벤트 수
    lost: int  # 그중 고친 룰이 못 잡는 수

    @property
    def kept(self) -> bool:
        return self.lost == 0


def _rows_by_recording(result: RunResult) -> dict[str, set[int]]:
    rows: dict[str, set[int]] = defaultdict(set)
    for match in result.matches:
        rows[Path(match.file_name).stem].add(match.event_row)
    return rows


def check_regression(
    expected: Sequence[Mapping[str, Any]], original: RunResult, repaired: RunResult
) -> list[Kept]:
    """고친 룰이 녹화에서 원래 잡던 이벤트를 여전히 잡는지 쌍마다 본다.

    `expected`는 보고서에 적힌 그 문항의 줄들이고, 두 실행 결과는 같은 녹화 저장소에 원래
    룰과 고친 룰을 돌린 것이다. 세는 단위는 이벤트가 아니라 (문항, 녹화) 쌍이다. 넓은 룰
    몇 개가 이벤트 수를 독차지하기 때문이다. 원래 잡던 이벤트를 하나라도 놓치면 그 쌍은
    잃은 것으로 친다. 고친 룰을 돌리지 못했으면 전부 잃은 것으로 친다.
    """
    if original.status is not Status.OK:
        raise RecordingsMismatch(f"the original rule did not run: {original.status.value}")
    before = _rows_by_recording(original)
    after = _rows_by_recording(repaired) if repaired.status is Status.OK else {}
    out = []
    for row in expected:
        sha256 = str(row["sha256"])
        rows = before.get(sha256, set())
        if len(rows) != row["events"]:
            raise RecordingsMismatch(
                f"{row['recording']}: original rule matched {len(rows)} events,"
                f" the report says {row['events']}"
            )
        lost = len(rows - after.get(sha256, set()))
        out.append(Kept(sha256, str(row["closeness"]), len(rows), lost))
    return out
