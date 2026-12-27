"""Shared enums used across all communication schemas."""

from enum import Enum


class Platform(str, Enum):
    WEB = "web"
    ANDROID = "android"


class AgentId(str, Enum):
    A1_FUNCTIONAL = "a1_functional"
    A2_HCI = "a2_hci"
    A3_SECURITY = "a3_security"
    A4_PERFORMANCE = "a4_performance"
    A5_VALIDATION = "a5_validation"
    A6_REPAIR = "a6_repair"
    A7_VERIFICATION = "a7_verification"


class FindingCategory(str, Enum):
    FUNCTIONAL = "functional"
    RUNTIME_ERROR = "runtime_error"
    UX = "ux"
    SECURITY = "security"
    PERFORMANCE = "performance"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ValidationStatus(str, Enum):
    UNVALIDATED = "unvalidated"
    CONFIRMED_BUG = "confirmed_bug"
    AGENT_ERROR = "agent_error"
    ENVIRONMENT_FAILURE = "environment_failure"
    EXPECTED_BEHAVIOR = "expected_behavior"
    INCONCLUSIVE = "inconclusive"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentStatus(str, Enum):
    UNAVAILABLE = "unavailable"  # not implemented yet
    IDLE = "idle"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
