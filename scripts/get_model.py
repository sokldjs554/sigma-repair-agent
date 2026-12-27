"""모델 파일을 고정된 판에서 받아 해시를 확인하고, 로컬 모델 서버(Ollama)에 등록한다.

    uv run python scripts/get_model.py qwen3-14b
    uv run python scripts/get_model.py qwen3-14b --ollama /path/to/ollama

받는 곳과 판, 파일의 sha256은 `src/sigma_repair_agent/llm/models.yml`에 있다. 해시가 다르면
등록하지 않는다. 이미 받은 파일은 다시 받지 않는다. 받다가 끊기거나 서버가 잠깐 거절하면
받은 데서 이어 받는다.
"""

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

from sigma_repair_agent.evalset.model import ROOT
from sigma_repair_agent.llm.download import DownloadFailed, download
from sigma_repair_agent.llm.models import download_url, load_profiles

MODELS = ROOT / "data" / "cache" / "models"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 22), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name", choices=sorted(load_profiles()))
    parser.add_argument("--ollama", default="ollama", help="ollama 실행 파일")
    parser.add_argument(
        "--discard-file", action="store_true", help="등록한 뒤 받은 파일을 지운다(디스크 절약)"
    )
    args = parser.parse_args()
    profile = load_profiles()[args.name]
    MODELS.mkdir(parents=True, exist_ok=True)
    target = MODELS / profile.file
    if not target.exists() or target.stat().st_size != profile.size:
        url = download_url(profile)
        print(f"받는 중: {url} ({profile.size / 1e9:.1f} GB)", flush=True)
        try:
            download(url, target, profile.size, report=lambda line: print(line, flush=True))
        except DownloadFailed as error:
            print(f"받지 못했다: {error}", file=sys.stderr)
            return 1
    actual = sha256_of(target)
    if actual != profile.sha256:
        print(f"해시가 다르다: {actual} (기대 {profile.sha256}). 등록하지 않는다", file=sys.stderr)
        return 1
    modelfile = MODELS / f"{profile.served}.Modelfile"
    modelfile.write_text(f"FROM {target}\n", encoding="utf-8")
    # 진행 표시가 수천 줄씩 찍히므로 화면에 내보내지 않는다. 실패했을 때만 끝부분을 보여 준다.
    created = subprocess.run(  # noqa: S603
        [args.ollama, "create", profile.served, "-f", str(modelfile)],
        capture_output=True,
        text=True,
        check=False,
    )
    if created.returncode != 0:
        print((created.stdout + created.stderr)[-2000:], file=sys.stderr)
        return 1
    print(f"등록했다: {profile.served} ({profile.file}, sha256 {actual[:12]})")
    if args.discard_file:
        target.unlink()
        modelfile.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
