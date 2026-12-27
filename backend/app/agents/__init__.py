from .base import BaseAgent, ExecutionBudget
from .functional_agent import FunctionalAgent
from .hci_agent import HciAgent
from .performance_agent import PerformanceAgent
from .repair_agent import RepairAgent
from .security_agent import SecurityAgent
from .validation_agent import ValidationAgent
from .verification_agent import VerificationAgent

ALL_AGENTS: tuple[type[BaseAgent], ...] = (
    FunctionalAgent,
    HciAgent,
    SecurityAgent,
    PerformanceAgent,
    ValidationAgent,
    RepairAgent,
    VerificationAgent,
)
REGISTRY: dict = {a.agent_id: a for a in ALL_AGENTS}

__all__ = ["ALL_AGENTS", "REGISTRY", "BaseAgent", "ExecutionBudget"]
