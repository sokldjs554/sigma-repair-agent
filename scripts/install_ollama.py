"""로컬 모델 서버(Ollama)의 정해진 판을 GitHub 릴리스에서 받아 푼다.

    python scripts/install_ollama.py data/cache/ollama            # GPU용 묶음까지
    python scripts/install_ollama.py data/cache/ollama --cpu-only

설치 스크립트를 실행하지 않고 릴리스 파일만 받는다. 판은 아래에 고정한다.
"""

import argparse
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "v0.40.26"
URL = f"https://github.com/ollama/ollama/releases/download/{VERSION}/ollama-linux-amd64.tar.zst"
SIZE = 1757318934
NOT_NEEDED = ("rocm", "vulkan", "mlx", "jetpack")  # 쓰지 않는 장치용 묶음
GPU_ONLY = ("cuda",)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", type=Path)
    parser.add_argument("--cpu-only", action="store_true")
    args = parser.parse_args()
    binary = args.target / "bin" / "ollama"
    if binary.exists():
        print(f"이미 있다: {binary}")
        return 0
    try:
        import zstandard
    except ImportError:
        print("zstandard가 필요하다: pip install zstandard", file=sys.stderr)
        return 1
    skip = NOT_NEEDED + (GPU_ONLY if args.cpu_only else ())
    args.target.mkdir(parents=True, exist_ok=True)
    print(f"받는 중: {URL} ({SIZE / 1e9:.1f} GB)", flush=True)
    with urllib.request.urlopen(URL, timeout=120) as reply:  # noqa: S310
        if int(reply.headers.get("Content-Length", SIZE)) != SIZE:
            print("릴리스 파일의 크기가 기록한 값과 다르다", file=sys.stderr)
            return 1
        with zstandard.ZstdDecompressor().stream_reader(reply) as stream:
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for member in archive:
                    if not any(word in member.name for word in skip):
                        archive.extract(member, args.target, filter="data")
    print(f"풀었다: {binary} ({VERSION})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
