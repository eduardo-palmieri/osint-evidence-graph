from fastapi import APIRouter

from osint_api.schemas import InvestigationRequest
from osint_api.services.orchestrator import OSINTOrchestrator

router = APIRouter(prefix="/investigations", tags=["investigations"])
orchestrator = OSINTOrchestrator()


@router.post("")
async def create_investigation(req: InvestigationRequest):
    result = await orchestrator.investigate(req)
    return result.model_dump()
