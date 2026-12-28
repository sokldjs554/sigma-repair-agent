"""읽기 전용 도구를 MCP 서버로 내놓는다.

MCP를 말하는 프로그램(데스크톱 앱, 편집기, 다른 에이전트)이 같은 도구를 쓸 수 있게 한다.
에이전트가 직접 부를 때와 같은 함수(`call_tool`)를 지나므로, 입력과 출력의 검사, 볼 수 있는
로그와 필드의 제한이 똑같이 적용된다. 서버가 볼 수 있는 로그 묶음은 띄울 때 정한다.

    uv run python -m sigma_repair_agent.cli mcp --logset win7=data/cache/stores/win7.sqlite
"""

import json
from typing import Any

import mcp_types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from sigma_repair_agent.tools.base import Scope, ToolError
from sigma_repair_agent.tools.registry import TOOLS, call_tool

INSTRUCTIONS = (
    "Read-only lookups over stored Windows process-creation logs: search events, count field "
    "values, and test a draft Sigma detection. Nothing can be changed through this server."
)


def build_server(scope: Scope) -> Server[Any]:
    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=tool.name,
                    description=tool.description,
                    input_schema=tool.Input.model_json_schema(),
                    output_schema=tool.Output.model_json_schema(),
                    annotations=types.ToolAnnotations(
                        read_only_hint=True, destructive_hint=False, open_world_hint=False
                    ),
                )
                for tool in TOOLS
            ]
        )

    async def run_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        try:
            result = call_tool(scope, params.name, params.arguments or {})
        except ToolError as error:
            # 실패는 실패로 알린다. 빈 결과로 바꾸지 않는다.
            text = f"{error.code}: {error}"
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=text)], is_error=True
            )
        text = json.dumps(result, ensure_ascii=False, sort_keys=True)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)], structured_content=result
        )

    return Server(
        "sigma-repair-agent",
        instructions=INSTRUCTIONS,
        on_list_tools=list_tools,
        on_call_tool=run_tool,
    )


async def serve(scope: Scope) -> None:
    """표준 입출력으로 서버를 돌린다."""
    server = build_server(scope)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())
