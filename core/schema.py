"""Pydantic models for agent actions validated by the Sentinel gateway."""

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

MAX_AGENT_ID_LENGTH = 128
MAX_TARGET_LENGTH = 2048


class ActionType(str, Enum):
    """Categories of operations an agent can request."""

    READ = "READ"
    WRITE = "WRITE"
    EXECUTE = "EXECUTE"
    NETWORK = "NETWORK"


class AgentAction(BaseModel):
    """Canonical action envelope submitted by agents for gateway validation."""

    model_config = ConfigDict(str_strip_whitespace=True)

    agent_id: str = Field(
        ...,
        min_length=1,
        max_length=MAX_AGENT_ID_LENGTH,
        description="Unique identifier of the requesting agent",
    )
    action_type: ActionType = Field(..., description="Category of the requested operation")
    target: str = Field(
        ...,
        min_length=1,
        max_length=MAX_TARGET_LENGTH,
        description="Resource, path, command, or endpoint targeted",
    )
    parameters: dict[str, Any] = Field(
        default_factory=dict, description="Optional action parameters"
    )
