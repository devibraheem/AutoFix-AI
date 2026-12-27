from fastapi import APIRouter

from app.config.settings import get_settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    """Liveness + which integrations are configured (booleans only, never values)."""
    s = get_settings()
    return {
        "status": "ok",
        "service": "autofix-ai-backend",
        "env": s.app_env,
        "configured": {
            "gemini": bool(s.gemini_api_key),
            "supabase": bool(s.supabase_url and s.supabase_service_role_key),
            "github": bool(s.github_token),
        },
    }
