from fastapi import APIRouter, Depends
from mcp.schemas import MCPTool, MCPCallToolRequest, MCPCallToolResponse
from security.auth import require_runtime_token

mcp_router = APIRouter(prefix="/mcp", dependencies=[Depends(require_runtime_token)])

@mcp_router.get("/tools/list")
async def list_tools() -> dict:
    """Expose registered OpenSarthi tools as MCP tools."""
    from tools.registry import all_tools
    tools = [
        MCPTool(
            name=t.name,
            description=t.description,
            input_schema={"type": "object", "properties": {}}  # Standard schema placeholder
        )
        for t in all_tools()
    ]
    return {"tools": [t.model_dump() for t in tools]}


def _approval_session():
    """Return a connected client session that can show permission dialogs, if any."""
    from api.websocket import manager
    return next(iter(manager.sessions.values()), None)


@mcp_router.post("/tools/call")
async def call_tool(request: MCPCallToolRequest) -> MCPCallToolResponse:
    """Execute an OpenSarthi tool via MCP, subject to the normal permission checks."""
    from tools.registry import get
    tool = get(request.name)
    if tool is None:
        return MCPCallToolResponse(
            content=[{"type": "text", "text": f"Unknown tool: {request.name}"}],
            is_error=True
        )
    try:
        # safe_execute enforces FORBIDDEN/DANGEROUS risk levels; dangerous tools are
        # routed to the connected client's permission dialog and denied when none exists.
        result = await tool.safe_execute(request.arguments, permission_manager=_approval_session())
        return MCPCallToolResponse(
            content=[{"type": "text", "text": result.observation or result.error or "Completed with no output"}],
            is_error=not result.success
        )
    except Exception as e:
        return MCPCallToolResponse(
            content=[{"type": "text", "text": f"Execution error: {str(e)}"}],
            is_error=True
        )
