from fastapi import APIRouter

from app.agents import ALL_AGENTS

router = APIRouter(tags=["agents"])


@router.get("/agents")
def list_agents() -> list[dict]:
    return [
        {
            "agent_id": a.agent_id.value,
            "description": a.description,
            "allowed_tools": list(a.allowed_tools),
            "status": "idle" if a.implemented else "unavailable",
        }
        for a in ALL_AGENTS
    ]
