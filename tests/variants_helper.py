"""변형 테스트용 자료. 실제 목록이나 로그가 아니라 손으로 쓴 합성 자료다."""

import json
from pathlib import Path
from typing import Any

from sigma_repair_agent.variants.catalog import Catalog
from sigma_repair_agent.variants.mutations import Context

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def write_models(folder: Path) -> Path:
    """실행 파일 세 개짜리 작은 목록을 만든다."""
    folder.mkdir(parents=True, exist_ok=True)
    plain = {
        "OptionCharSubstitution": {"AppliesTo": ["argument"], "OutputOptionChars": ["/", "-"]},
        "FilePathTransformer": {
            "AppliesTo": ["path"],
            "PathTraversal": True,
            "SubstituteSlashes": True,
            "ExtraSlashes": False,
        },
        "QuoteInsertion": {"AppliesTo": ["argument", "value"]},
    }
    shell = {
        "OptionCharSubstitution": {"AppliesTo": ["argument"], "OutputOptionChars": ["-", "/"]},
        "Shorthands": {"AppliesTo": ["argument"]},
        "FilePathTransformer": {"AppliesTo": ["path"], "PathTraversal": True},
        "QuoteInsertion": {"AppliesTo": ["argument"]},
    }
    arguments = [
        {"Arguments": ["-noprofile"], "ValueCount": 0},
        {"Arguments": ["-nologo"], "ValueCount": 0},
        {"Arguments": ["-executionpolicy", "-ep"], "ValueCount": 1},
        {"Arguments": ["-c", "-command"], "ValueCount": 1},
    ]
    fetcher = {"QuoteInsertion": {"AppliesTo": ["value", "url", "path"]}}  # 옵션은 허용하지 않는다
    models = (("reg", plain, []), ("powershell", shell, arguments), ("fetcher", fetcher, []))
    for name, modifiers, listed in models:
        profile = {
            "platform": "windows",
            "executableVersion": "1.0",
            "operatingSystemVersion": "test",
            "parameters": {"modifiers": modifiers, "arguments": listed},
        }
        (folder / f"{name}.json").write_text(json.dumps({"profiles": [profile]}))
    return folder


def context(
    tmp_path: Path, pairs: dict[tuple[str, str], list[tuple[str, str]]] | None = None
) -> Context:
    catalog = Catalog.load(write_models(tmp_path / "models"))
    allowed = {key: frozenset(frozenset(p) for p in value) for key, value in (pairs or {}).items()}
    return Context(catalog, allowed)


def raw_record(image: str, command_line: str, record_id: int = 1, **extra: Any) -> dict[str, Any]:
    """pyevtx가 주는 것과 같은 모양의 프로세스 생성 레코드."""
    return {
        "Event": {
            "#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
            "System": {
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
                "EventID": 1,
                "TimeCreated": {"#attributes": {"SystemTime": "2026-01-01T00:00:00.000000Z"}},
                "EventRecordID": record_id,
                "Channel": SYSMON,
                "Computer": "test-host",
            },
            "EventData": {
                "RuleName": "-",
                "ProcessGuid": f"{{guid-{record_id}}}",
                "Image": image,
                "CommandLine": command_line,
                "Hashes": "SHA256=00",
                "OriginalFileName": image.rsplit("\\", 1)[-1],
                **extra,
            },
        }
    }
