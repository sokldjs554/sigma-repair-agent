"""EVTX 레코드를 Windows 이벤트 XML로 옮겨 적는다. 변형 로그는 이 형식으로 저장한다.

원본을 다시 읽었을 때와 필드가 하나도 다르지 않아야 하므로, 옮겨 적은 뒤 다시 읽어
확인한다(`write_checked`). 확인에 실패하면 그 로그는 쓰지 않는다.
"""

import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any
from xml.sax.saxutils import quoteattr

from sigma_repair_agent.logs.events import Event, normalize
from sigma_repair_agent.logs.readers import ReadReport, read_xml

EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
# 합성 자료임을 이벤트 안에 남기는 필드. 룰이 볼 일이 없는 이름과 값이다.
# 예전 프로젝트 이름이 들어 있다. 바꾸면 고정한 변형 로그의 해시가 전부 달라지므로 그대로 둔다.
SYNTHETIC_FIELD = "RuleproofSynthetic"


class NotRepresentable(ValueError):
    """이 레코드는 XML로 옮기면 내용이 달라진다."""


def read_raw_records(path: Path) -> Iterator[dict[str, Any]]:
    from evtx import PyEvtxParser  # 네이티브 모듈이라 쓸 때 불러온다

    for record in PyEvtxParser(str(path)).records_json():
        yield json.loads(record["data"])


def _scalar(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    raise NotRepresentable(f"nested value of type {type(value).__name__}")


def _escape(text: str) -> str:
    for ch in text:
        code = ord(ch)
        if code < 0x20 and ch not in "\t\n\r":
            raise NotRepresentable(f"control character U+{code:04X}")
    return (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#13;")
    )


def _element(name: str, text: str | None, attributes: Mapping[str, Any] | None = None) -> str:
    attrs = "".join(
        f" {key}={quoteattr(str(_scalar(value)))}" for key, value in (attributes or {}).items()
    )
    if text is None:
        return f"<{name}{attrs}/>"
    if text == "":
        raise NotRepresentable(f"empty text in <{name}> reads back as a missing value")
    return f"<{name}{attrs}>{_escape(text)}</{name}>"


def record_xml(raw: Mapping[str, Any], edits: Mapping[str, str], marker: str | None) -> str:
    """레코드 하나를 XML로 쓴다. `edits`에 있는 EventData 값만 바꾼다."""
    event = raw.get("Event")
    if not isinstance(event, Mapping) or not isinstance(event.get("System"), Mapping):
        raise NotRepresentable("no Event/System")
    if "UserData" in event or not isinstance(event.get("EventData"), Mapping):
        raise NotRepresentable("only named EventData is supported")
    parts = [f'<Event xmlns="{EVENT_NAMESPACE}"><System>']
    for name, value in event["System"].items():
        if isinstance(value, Mapping):
            parts.append(_element(name, _scalar(value.get("#text")), value.get("#attributes")))
        else:
            parts.append(_element(name, _scalar(value)))
    parts.append("</System><EventData>")
    data = dict(event["EventData"])
    data.pop("#attributes", None)
    missing = set(edits) - set(data)
    if missing:
        raise NotRepresentable(f"edited fields not in the record: {sorted(missing)}")
    data.update(edits)
    if marker is not None:
        data[SYNTHETIC_FIELD] = marker
    for name, value in data.items():
        parts.append(_element("Data", _scalar(value), {"Name": name}))
    parts.append("</EventData></Event>")
    return "".join(parts)


def expected_fields(raw: Mapping[str, Any], edits: Mapping[str, str], marker: str | None) -> Event:
    """원본을 EVTX에서 읽었을 때의 이벤트에, 의도한 변경만 더한 것."""
    event = normalize(raw)
    fields = dict(event.fields)
    fields.update(edits)
    if marker is not None:
        fields[SYNTHETIC_FIELD] = marker
    return Event(event.channel, event.event_id, event.record_id, event.timestamp, fields)


def write_checked(
    path: Path,
    records: list[Mapping[str, Any]],
    edits: Mapping[int, Mapping[str, str]],
    marker: str | None,
) -> None:
    """레코드들을 XML 파일 하나로 쓰고, 다시 읽어 의도한 필드와 같은지 확인한다.

    `edits`는 레코드 순번 → 바꿀 필드다.
    """
    text = "\n".join(record_xml(r, edits.get(i, {}), marker) for i, r in enumerate(records)) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")
    report = ReadReport()
    back = list(read_xml(path, report))
    want = [expected_fields(r, edits.get(i, {}), marker) for i, r in enumerate(records)]
    if report.unreadable or [e.fields for e in back] != [e.fields for e in want]:
        path.unlink()
        raise NotRepresentable("the XML does not read back as the intended events")
