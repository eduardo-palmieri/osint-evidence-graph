from fastapi import APIRouter, HTTPException

from osint_api.schemas import ToolInvocationRequest
from osint_api.services.orchestrator import OSINTOrchestrator

router = APIRouter(prefix="/tools", tags=["tools"])
orchestrator = OSINTOrchestrator()


@router.get("")
async def list_tools():
    return [tool.model_dump() for tool in orchestrator.registry.list_tools()]


@router.post("/invoke")
async def invoke_tool(req: ToolInvocationRequest):
    result = await orchestrator.invoke_tool(
        req.tool,
        req.target,
        req.target_type,
        req.max_results,
        **req.params,
    )
    if not result.success and result.errors and result.source == req.tool and result.errors[0].startswith("Unknown tool"):
        raise HTTPException(status_code=404, detail=result.errors[0])
    return result.model_dump()
