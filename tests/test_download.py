"""큰 파일 받기: 서버가 거절하거나 중간에 끊어도 받은 데서 이어 받는다."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from sigma_repair_agent.llm.download import DownloadFailed, download

BODY = bytes(range(256)) * 40  # 10,240바이트


def serve(script: list[str], ranges: bool = True) -> tuple[ThreadingHTTPServer, list[str]]:
    """`script`의 순서대로 답하는 서버. "429", "404", "cut"(반만 주고 끊음), "ok"."""
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            step = script.pop(0) if script else "ok"
            asked = self.headers.get("Range", "")
            seen.append(f"{step} {asked}".strip())
            if step in ("429", "404"):
                self.send_response(int(step))
                self.send_header("Retry-After", "7")
                self.end_headers()
                return
            start = int(asked.removeprefix("bytes=").rstrip("-")) if asked and ranges else 0
            body = BODY[start:]
            self.send_response(206 if start else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body[: len(body) // 2] if step == "cut" else body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


def fetch(tmp_path: Path, script: list[str], **options: object) -> tuple[Path, list[str], list]:
    server, seen = serve(script, ranges=bool(options.pop("ranges", True)))
    target, waits = tmp_path / "model.gguf", []
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/model.gguf"
        download(  # type: ignore[arg-type]
            url, target, len(BODY), sleep=waits.append, report=lambda _: None, **options
        )
    finally:
        server.shutdown()
    return target, seen, waits


def test_plain_download(tmp_path: Path) -> None:
    target, seen, waits = fetch(tmp_path, ["ok"])
    assert target.read_bytes() == BODY
    assert seen == ["ok"]
    assert waits == []
    assert not (tmp_path / "model.gguf.part").exists()


def test_too_many_requests_is_retried_after_the_time_the_server_asked(tmp_path: Path) -> None:
    target, seen, waits = fetch(tmp_path, ["429", "429", "ok"])
    assert target.read_bytes() == BODY
    assert waits == [7.0, 7.0]


def test_cut_connection_resumes_from_what_was_received(tmp_path: Path) -> None:
    target, seen, waits = fetch(tmp_path, ["cut", "ok"])
    assert target.read_bytes() == BODY
    assert seen == ["cut", f"ok bytes={len(BODY) // 2}-"]


def test_refusal_after_a_partial_download_keeps_the_part(tmp_path: Path) -> None:
    target, seen, _ = fetch(tmp_path, ["cut", "429", "ok"])
    assert target.read_bytes() == BODY
    assert seen[-1] == f"ok bytes={len(BODY) // 2}-"


def test_server_without_resume_support_starts_over(tmp_path: Path) -> None:
    target, _, _ = fetch(tmp_path, ["cut", "ok"], ranges=False)
    assert target.read_bytes() == BODY


def test_gives_up_after_the_allowed_attempts(tmp_path: Path) -> None:
    with pytest.raises(DownloadFailed, match="3번"):
        fetch(tmp_path, ["429"] * 5, attempts=3)
    assert not (tmp_path / "model.gguf").exists()


def test_missing_file_is_not_retried(tmp_path: Path) -> None:
    with pytest.raises(DownloadFailed, match="404"):
        fetch(tmp_path, ["404", "ok"])
