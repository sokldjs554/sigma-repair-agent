"""큰 파일을 받는다. 끊기거나 서버가 잠깐 거절하면 받은 데서 이어 받는다.

모델 파일은 수 GB라서 한 번에 끝까지 받지 못하는 일이 흔하다. 무료 노트북은 여러 사람이 같은
주소로 나가므로 "요청이 너무 많다"(429)는 답도 자주 받는다. 그때 처음부터 다시 받지 않는다.
"""

import http.client
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}
BLOCK = 1 << 22


class DownloadFailed(RuntimeError):
    pass


def _wait(error: Exception, attempt: int, longest: float) -> float:
    """다음 시도까지 기다릴 초. 서버가 알려 준 시간이 있으면 그것을 따른다."""
    asked = None
    if isinstance(error, urllib.error.HTTPError):
        value = error.headers.get("Retry-After", "") if error.headers else ""
        asked = float(value) if value.isdigit() else None
    return min(longest, asked if asked is not None else 5.0 * 2**attempt)


def download(
    url: str,
    target: Path,
    size: int,
    *,
    attempts: int = 8,
    longest_wait: float = 300.0,
    timeout: float = 120.0,
    sleep: Callable[[float], None] = time.sleep,
    report: Callable[[str], None] = print,
) -> None:
    """`url`을 `target`에 받는다. 받는 동안은 `.part` 파일에 쌓고, 크기가 맞으면 이름을 바꾼다."""
    partial = target.with_name(target.name + ".part")
    failures = 0
    while True:
        have = partial.stat().st_size if partial.exists() else 0
        if have > size:
            partial.unlink()
            have = 0
        if have == size:
            break
        request = urllib.request.Request(url)  # noqa: S310
        if have:
            request.add_header("Range", f"bytes={have}-")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as reply:  # noqa: S310
                # 이어 받기를 요청했는데 처음부터 주는 서버면 처음부터 다시 쓴다.
                resumed = have > 0 and reply.status == 206
                with partial.open("ab" if resumed else "wb") as out:
                    done = have if resumed else 0
                    for block in iter(lambda: reply.read(BLOCK), b""):
                        out.write(block)
                        before, done = done, done + len(block)
                        if done // (1 << 30) != before // (1 << 30):
                            report(f"  {done / 1e9:.1f} GB")
        except urllib.error.HTTPError as error:
            if error.code not in RETRY_STATUS:
                raise DownloadFailed(f"{url}: HTTP {error.code}") from error
            problem: Exception = error
        except (OSError, http.client.HTTPException) as error:  # 끊김, 시간 초과, 덜 받은 응답
            problem = error
        else:
            got = partial.stat().st_size
            if got == size:
                break
            if got > have:
                failures = 0  # 조금이라도 더 받았으면 실패 횟수를 처음부터 센다
                continue
            problem = DownloadFailed("서버가 내용 없이 끊었다")
        got = partial.stat().st_size if partial.exists() else 0
        if got > have:
            failures = 0
        failures += 1
        if failures >= attempts:
            raise DownloadFailed(f"{url}: {attempts}번 시도했지만 받지 못했다 ({problem})")
        wait = _wait(problem, failures - 1, longest_wait)
        report(f"  잠깐 막혔다({problem}). {wait:.0f}초 뒤에 {got / 1e9:.1f} GB부터 이어 받는다")
        sleep(wait)
    partial.replace(target)
