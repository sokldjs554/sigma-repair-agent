import hashlib
import json
import urllib.error
from pathlib import Path

import pytest

from sigma_repair_agent.llm import client as llm
from sigma_repair_agent.llm.client import (
    LLMError,
    Message,
    MissingResponse,
    OpenAICompatible,
    Recorded,
    Request,
    Response,
)
from sigma_repair_agent.llm.models import download_url, load_profiles

REQUEST = Request("m", (Message("system", "s"), Message("user", "u")), note=(("rule_id", "r1"),))


def reply(text: str = "answer", **more: object) -> bytes:
    body = {"choices": [{"message": {"role": "assistant", "content": text}}], **more}
    return json.dumps(body).encode()


class Server:
    def __init__(self, *replies: bytes | Exception) -> None:
        self.replies, self.calls = list(replies), []  # type: ignore[var-annotated]

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> bytes:
        self.calls.append((url, headers, json.loads(body)))
        item = self.replies.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_the_same_request_has_the_same_key() -> None:
    assert REQUEST.key() == Request("m", REQUEST.messages).key()  # 메모는 요청이 아니다
    others = [
        Request("other", REQUEST.messages),
        Request("m", (Message("user", "u"),)),
        Request("m", REQUEST.messages, sample=1),
        Request("m", REQUEST.messages, temperature=0.5),
        Request("m", REQUEST.messages, extra=(("think", False),)),
    ]
    assert len({REQUEST.key(), *(r.key() for r in others)}) == 6


def test_a_request_is_sent_in_the_chat_format() -> None:
    server = Server(reply(usage={"prompt_tokens": 7, "completion_tokens": 3}, model="served"))
    client = OpenAICompatible("http://host:1/v1/", api_key="k", transport=server)
    request = Request("m", REQUEST.messages, seed=5, sample=2, extra=(("think", False),))
    answer = client.complete(request)
    url, headers, body = server.calls[0]
    assert url == "http://host:1/v1/chat/completions"
    assert headers["Authorization"] == "Bearer k"
    assert body == {
        "model": "m",
        "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
        "temperature": 0.0,
        "max_tokens": 2000,
        "seed": 7,
        "stream": False,
        "think": False,
    }
    assert (answer.text, answer.prompt_tokens, answer.completion_tokens) == ("answer", 7, 3)
    assert answer.served_model == "served"


def test_changing_the_server_keeps_the_shape_of_the_answer() -> None:
    plain = OpenAICompatible("http://local:11434/v1", transport=Server(reply("x")))
    rich = OpenAICompatible(
        "https://api.example/v1",
        api_key="k",
        transport=Server(reply("x", id="1", usage={"prompt_tokens": 1}, system_fingerprint="f")),
    )
    a, b = plain.complete(REQUEST), rich.complete(REQUEST)
    assert isinstance(a, Response) and isinstance(b, Response) and a.text == b.text == "x"
    assert a.prompt_tokens is None and b.prompt_tokens == 1
    # 열쇠가 없으면 인증 머리말을 보내지 않는다.
    no_key = Server(reply())
    OpenAICompatible("http://local/v1", transport=no_key).complete(REQUEST)
    assert "Authorization" not in no_key.calls[0][1]


@pytest.mark.parametrize("raw", [b"not json", b"{}", b'{"choices": []}', reply(None)])  # type: ignore[arg-type]
def test_an_answer_in_another_shape_is_an_error(raw: bytes) -> None:
    with pytest.raises(LLMError):
        OpenAICompatible("http://h/v1", transport=Server(raw)).complete(REQUEST)


def test_a_failing_server_is_retried_but_a_refused_request_is_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(llm.time, "sleep", lambda _: None)
    flaky = Server(urllib.error.URLError("down"), TimeoutError(), reply("late"))
    assert OpenAICompatible("http://h/v1", transport=flaky).complete(REQUEST).text == "late"
    dead = Server(*[urllib.error.URLError("down")] * 3)
    with pytest.raises(LLMError, match="답하지 않는다"):
        OpenAICompatible("http://h/v1", transport=dead).complete(REQUEST)
    refused = Server(urllib.error.HTTPError("u", 400, "bad", {}, None))  # type: ignore[arg-type]
    with pytest.raises(LLMError):
        OpenAICompatible("http://h/v1", transport=refused).complete(REQUEST)
    assert len(refused.calls) == 1
    with pytest.raises(LLMError):
        OpenAICompatible("file:///etc/passwd")


def test_answers_are_stored_and_replayed_without_a_server(tmp_path: Path) -> None:
    server = Server(reply("first", usage={"prompt_tokens": 4, "completion_tokens": 2}))
    store = tmp_path / "run" / "item.jsonl"
    live = Recorded(OpenAICompatible("http://h/v1", transport=server), store)
    first = live.complete(REQUEST)
    again = live.complete(REQUEST)  # 같은 요청은 서버에 다시 묻지 않는다
    assert len(server.calls) == 1 and first == again
    record = json.loads(store.read_text(encoding="utf-8"))
    assert (
        record["key"] == REQUEST.key() and record["rule_id"] == "r1" and record["text"] == "first"
    )

    replay = Recorded(None, None, known=llm.load_responses([store]))
    assert replay.complete(REQUEST) == first
    assert [r["key"] for r in replay.used] == [REQUEST.key()]
    # 저장된 응답이 없는 요청은 지어내지 않고 멈춘다.
    with pytest.raises(MissingResponse):
        replay.complete(Request("m", (Message("user", "something else"),)))


def test_every_model_names_where_it_comes_from() -> None:
    profiles = load_profiles()
    assert {"qwen3-14b", "phi-4"} <= set(profiles)
    for profile in profiles.values():
        assert profile.source.startswith("https://huggingface.co/")
        assert len(profile.revision) == 40 and len(profile.sha256) == 64 and profile.license
        assert download_url(profile).endswith(f"/resolve/{profile.revision}/{profile.file}")


# --- 도구 호출 --------------------------------------------------------------------------------

TOOL = {"name": "search_events", "description": "d", "parameters": {"type": "object"}}


def test_a_request_without_tools_keeps_the_key_it_always_had() -> None:
    """도구를 쓰지 않는 요청의 열쇠는 예전과 같아야 한다. 다르면 저장해 둔 응답을 못 쓴다."""
    plain = json.dumps(
        {
            "model": "m",
            "messages": [["system", "s"], ["user", "u"]],
            "temperature": 0.0,
            "max_tokens": 2000,
            "seed": 0,
            "sample": 0,
            "extra": [],
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    assert REQUEST.key() == hashlib.sha256(plain.encode("utf-8")).hexdigest()
    with_tools = Request("m", REQUEST.messages, tools=(TOOL,))
    assert with_tools.key() != REQUEST.key()
    call = llm.ToolCall("search_events", "{}", "call_1")
    asked = Message("assistant", "", (call,))
    told = Message("tool", "{}", tool_call_id="call_1")
    longer = Request("m", (*REQUEST.messages, asked, told), tools=(TOOL,))
    assert longer.key() not in (with_tools.key(), REQUEST.key())


def test_tools_are_offered_and_the_calls_the_model_asks_for_are_read() -> None:
    asked = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call_x9",
                "type": "function",
                "function": {"name": "search_events", "arguments": '{"logset": "attack"}'},
            },
            # 인자를 글이 아니라 이미 읽은 값으로 주는 서버도 있다.
            {"id": "call_y1", "function": {"name": "field_values", "arguments": {"b": 1, "a": 2}}},
        ],
    }
    server = Server(json.dumps({"choices": [{"message": asked}]}).encode())
    client = OpenAICompatible("http://localhost:1/v1", transport=server)
    call = llm.ToolCall("search_events", "{}", "call_1")
    conversation = (
        *REQUEST.messages,
        Message("assistant", "", (call,)),
        Message("tool", '{"matched": 0}', tool_call_id="call_1"),
    )
    answer = client.complete(Request("m", conversation, tools=(TOOL,)))
    assert answer.text == ""
    # 서버가 붙인 번호는 버린다. 실행마다 달라서, 쓰면 같은 대화의 열쇠가 달라진다.
    assert answer.tool_calls == (
        llm.ToolCall("search_events", '{"logset": "attack"}'),
        llm.ToolCall("field_values", '{"a": 2, "b": 1}'),
    )
    (_, _, body) = server.calls[0]
    assert body["tools"] == [{"type": "function", "function": TOOL}]
    assert body["messages"][2]["tool_calls"] == [
        {
            "id": "call_1",
            "type": "function",
            "function": {"name": "search_events", "arguments": "{}"},
        }
    ]
    assert body["messages"][3] == {
        "role": "tool",
        "content": '{"matched": 0}',
        "tool_call_id": "call_1",
    }
    assert "tool_calls" not in body["messages"][0] and "tool_call_id" not in body["messages"][0]


def test_requested_tool_calls_are_stored_and_replayed(tmp_path: Path) -> None:
    asked = {
        "content": "",
        "tool_calls": [{"function": {"name": "search_events", "arguments": "{}"}}],
    }
    server = Server(json.dumps({"choices": [{"message": asked}]}).encode())
    request = Request("m", REQUEST.messages, tools=(TOOL,))
    live = Recorded(
        OpenAICompatible("http://localhost:1/v1", transport=server), tmp_path / "a.jsonl"
    )
    first = live.complete(request)
    again = Recorded(None, None, known=llm.load_responses([tmp_path / "a.jsonl"])).complete(request)
    assert first.tool_calls == again.tool_calls == (llm.ToolCall("search_events", "{}"),)
    # 도구를 요청하지 않은 답의 기록에는 그 항목이 없다. 예전 기록과 모양이 같다.
    plain = Recorded(
        OpenAICompatible("http://localhost:1/v1", transport=Server(reply())), tmp_path / "b.jsonl"
    )
    plain.complete(REQUEST)
    assert "tool_calls" not in plain.used[0]
