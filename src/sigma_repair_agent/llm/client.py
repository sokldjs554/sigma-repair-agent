"""LLM에 요청을 보내고, 받은 응답을 저장해 두었다가 다시 쓴다.

연결 대상은 "OpenAI 호환 채팅 API"를 말하는 서버면 된다. 로컬 모델 서버(Ollama, llama.cpp,
vLLM)와 외부 API가 모두 이 형식을 받는다. 그래서 주소와 모델 이름만 바꾸면 연결 대상이
바뀐다.

응답은 요청의 해시를 열쇠로 파일에 쌓는다. 같은 요청이 다시 오면 서버에 묻지 않고 저장된
응답을 돌려준다. GPU가 없는 곳(CI, 데모의 "저장된 실행")에서는 저장된 응답만으로 같은
실행을 재생한다. 저장된 응답이 없는 요청이 오면 지어내지 않고 멈춘다.

요청에 도구 목록을 넣으면 모델은 글 대신 "이 도구를 이 인자로 불러 달라"고 답할 수 있다.
여기서는 그 요청을 받아 적기만 한다. 도구를 실제로 부르고 인자를 검사하는 것은 도구 쪽이다.
"""

import hashlib
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


class LLMError(RuntimeError):
    """서버가 답하지 않았거나 답의 모양이 틀렸다."""


class MissingResponse(LLMError):
    """재생하려는데 저장된 응답이 없다."""


@dataclass(frozen=True)
class ToolCall:
    """모델이 요청한 도구 호출 하나. 인자는 모델이 쓴 JSON 글 그대로다."""

    name: str
    arguments: str
    id: str = ""  # 대화에 넣을 때 붙이는 번호. 서버가 준 번호는 쓰지 않는다(실행마다 달라서)


@dataclass(frozen=True)
class Message:
    role: str  # "system", "user", "assistant", "tool"
    content: str
    tool_calls: tuple[ToolCall, ...] = ()  # assistant가 요청한 도구 호출
    tool_call_id: str = ""  # tool 메시지가 어느 호출의 결과인지

    def body(self) -> dict[str, Any]:
        """서버에 보내는 모양."""
        out: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            out["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {"name": call.name, "arguments": call.arguments},
                }
                for call in self.tool_calls
            ]
        if self.tool_call_id:
            out["tool_call_id"] = self.tool_call_id
        return out

    def key_part(self) -> list[Any]:
        """요청의 열쇠에 들어가는 모양. 도구를 쓰지 않는 메시지는 예전과 같다."""
        part: list[Any] = [self.role, self.content]
        if self.tool_calls:
            part.append([[c.id, c.name, c.arguments] for c in self.tool_calls])
        if self.tool_call_id:
            part.append(self.tool_call_id)
        return part


@dataclass(frozen=True)
class Request:
    model: str  # 서버에 보내는 모델 이름
    messages: tuple[Message, ...]
    temperature: float = 0.0
    max_tokens: int = 2000
    seed: int = 0
    sample: int = 0  # 같은 요청을 여러 번 뽑을 때의 번호
    extra: tuple[tuple[str, Any], ...] = ()  # 모델별로 더 보내는 설정
    note: tuple[tuple[str, str], ...] = ()  # 저장할 때 함께 적는 것. 요청에는 들어가지 않는다
    tools: tuple[Mapping[str, Any], ...] = ()  # 모델이 부를 수 있는 도구: 이름, 설명, 인자의 스키마

    def key(self) -> str:
        """같은 요청이면 같은 열쇠다. `note`는 요청의 내용이 아니므로 뺀다."""
        body = {
            "model": self.model,
            "messages": [m.key_part() for m in self.messages],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "seed": self.seed,
            "sample": self.sample,
            "extra": sorted(self.extra),
        }
        if self.tools:
            body["tools"] = list(self.tools)
        text = json.dumps(body, ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Response:
    text: str
    seconds: float
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    served_model: str | None = None  # 서버가 실제로 답했다고 밝힌 모델
    tool_calls: tuple[ToolCall, ...] = ()  # 글 대신(또는 함께) 요청한 도구 호출


class ChatClient(Protocol):
    def complete(self, request: Request) -> Response: ...


Transport = Callable[[str, dict[str, str], bytes, float], bytes]


def _arguments(value: Any) -> str:
    """도구 호출의 인자를 글로 맞춘다. 서버에 따라 글로도, 이미 읽은 값으로도 온다."""
    if isinstance(value, str):
        return value
    return json.dumps({} if value is None else value, ensure_ascii=False, sort_keys=True)


def _post(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> bytes:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout_s) as reply:  # noqa: S310
        data: bytes = reply.read()
    return data


class OpenAICompatible:
    """OpenAI 호환 채팅 API를 말하는 서버에 연결한다."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        timeout_s: float = 900.0,
        retries: int = 2,
        transport: Transport = _post,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise LLMError(f"주소가 http(s)로 시작하지 않는다: {base_url}")
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._headers = {"Content-Type": "application/json"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"
        self._timeout_s, self._retries, self._transport = timeout_s, retries, transport

    def complete(self, request: Request) -> Response:
        body = {
            **dict(request.extra),
            "model": request.model,
            "messages": [m.body() for m in request.messages],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "seed": request.seed + request.sample,
            "stream": False,
        }
        if request.tools:
            body["tools"] = [{"type": "function", "function": dict(t)} for t in request.tools]
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        started = time.monotonic()
        raw = self._send(data)
        seconds = time.monotonic() - started
        try:
            reply = json.loads(raw)
            message = reply["choices"][0]["message"]
            text = message["content"]
            calls = tuple(
                ToolCall(str(c["function"]["name"]), _arguments(c["function"].get("arguments")))
                for c in message.get("tool_calls") or ()
            )
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise LLMError(f"서버의 답이 채팅 API 형식이 아니다: {raw[:200]!r}") from error
        if text is None and calls:
            text = ""  # 도구만 요청한 답에는 본문이 없다
        if not isinstance(text, str):
            raise LLMError("서버의 답에 본문이 없다")
        usage = reply.get("usage") or {}
        return Response(
            text=text,
            seconds=round(seconds, 3),
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            served_model=reply.get("model"),
            tool_calls=calls,
        )

    def _send(self, data: bytes) -> bytes:
        last: Exception | None = None
        for attempt in range(self._retries + 1):
            try:
                return self._transport(self._url, self._headers, data, self._timeout_s)
            except urllib.error.HTTPError as error:
                if error.code < 500:  # 요청이 틀렸다. 다시 보내도 같다
                    detail = error.read()[:300].decode("utf-8", "replace")
                    raise LLMError(f"서버가 요청을 거절했다 ({error.code}): {detail}") from error
                last = error
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                last = error
            time.sleep(min(2**attempt, 10))
        raise LLMError(f"서버가 답하지 않는다: {last}")


def load_responses(paths: Iterable[Path]) -> dict[str, dict[str, Any]]:
    """저장된 응답을 읽는다. 열쇠 → 기록."""
    records: dict[str, dict[str, Any]] = {}
    for path in paths:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                records[record["key"]] = record
    return records


class Recorded:
    """저장된 응답이 있으면 그것을 쓰고, 없으면 서버에 물어 저장한다.

    `inner`가 없으면 재생만 한다. 그때 저장된 응답이 없는 요청이 오면 `MissingResponse`다.
    """

    def __init__(
        self,
        inner: ChatClient | None,
        write_to: Path | None,
        *,
        known: Mapping[str, dict[str, Any]] | None = None,
    ) -> None:
        self._inner, self._path = inner, write_to
        self._records = dict(known or {})
        if write_to is not None:
            self._records.update(load_responses([write_to]))
        self.used: list[dict[str, Any]] = []  # 이번 실행에서 쓴 기록. 쓴 순서대로

    def complete(self, request: Request) -> Response:
        key = request.key()
        record = self._records.get(key)
        if record is None:
            if self._inner is None:
                raise MissingResponse(f"저장된 응답이 없다: {key[:12]} ({dict(request.note)})")
            reply = self._inner.complete(request)
            record = {
                "key": key,
                **dict(request.note),
                "model": request.model,
                "sample": request.sample,
                "served_model": reply.served_model,
                "seconds": reply.seconds,
                "prompt_tokens": reply.prompt_tokens,
                "completion_tokens": reply.completion_tokens,
                "text": reply.text,
            }
            if reply.tool_calls:
                record["tool_calls"] = [[c.name, c.arguments] for c in reply.tool_calls]
            self._records[key] = record
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a", encoding="utf-8") as out:
                    out.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        self.used.append(record)
        return Response(
            text=record["text"],
            seconds=record["seconds"],
            prompt_tokens=record.get("prompt_tokens"),
            completion_tokens=record.get("completion_tokens"),
            served_model=record.get("served_model"),
            tool_calls=tuple(ToolCall(n, a) for n, a in record.get("tool_calls") or ()),
        )
