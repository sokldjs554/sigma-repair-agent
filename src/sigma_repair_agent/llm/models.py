"""평가에 쓰는 모델의 설정. 모델을 바꾸는 것은 이 목록의 이름을 바꾸는 것이다."""

from dataclasses import dataclass
from importlib import resources
from typing import Any

import yaml


@dataclass(frozen=True)
class ModelProfile:
    name: str  # 보고서와 파일 이름에 쓰는 짧은 이름
    served: str  # 서버에 보내는 모델 이름
    source: str  # 모델 파일의 출처
    revision: str  # 출처의 고정된 판
    file: str  # 그 판에서 받는 파일
    sha256: str
    size: int
    license: str
    max_tokens: int
    extra: tuple[tuple[str, Any], ...]
    evaluation: bool = True  # 거짓이면 코드가 도는지 보는 용도다. 결과를 보고서에 넣지 않는다


def load_profiles() -> dict[str, ModelProfile]:
    text = resources.files("sigma_repair_agent.llm").joinpath("models.yml").read_text("utf-8")
    profiles = {}
    for name, body in yaml.safe_load(text)["models"].items():
        profiles[name] = ModelProfile(
            name=name,
            served=body["served"],
            source=body["source"],
            revision=body["revision"],
            file=body["file"],
            sha256=body["sha256"],
            size=int(body["size"]),
            license=body["license"],
            max_tokens=int(body.get("max_tokens", 2000)),
            extra=tuple(sorted((body.get("extra") or {}).items())),
            evaluation=bool(body.get("evaluation", True)),
        )
    return profiles


def download_url(profile: ModelProfile) -> str:
    return f"{profile.source}/resolve/{profile.revision}/{profile.file}"
