"""쓸 수 있는 도구의 목록. 모델에 넘기는 목록과 MCP 서버가 내놓는 목록이 여기서 나온다."""

from typing import Any

from sigma_repair_agent.tools.base import Scope, Tool, ToolError, call
from sigma_repair_agent.tools.field_values import FieldValues
from sigma_repair_agent.tools.search_events import SearchEvents
from sigma_repair_agent.tools.test_detection import TestDetection

TOOLS: tuple[Tool, ...] = (SearchEvents(), FieldValues(), TestDetection())


def find(name: str) -> Tool:
    for tool in TOOLS:
        if tool.name == name:
            return tool
    known = ", ".join(t.name for t in TOOLS)
    raise ToolError("not_allowed", f"unknown tool {name!r}. Tools: {known}")


def call_tool(scope: Scope, name: str, arguments: Any) -> dict[str, Any]:
    """이름으로 도구를 찾아 부른다. 모델이 부르든 MCP 클라이언트가 부르든 이 함수를 지난다."""
    return call(find(name), scope, arguments)
