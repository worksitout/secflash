"""The Agent prompts page (Resources in the sidebar): every prompt this install serves over MCP,
read only, for anyone signed in: the pen-test chain's steps, check as you write and the prompt
library, each with its text exactly as the MCP server serves it under the same prompt name.
Uses: app.agent_roles.served, app.deps (current_user). Used by: app.main.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.agent_roles import served
from app.deps import current_user
from app.models import User

router = APIRouter(prefix="/api/agent-prompts", tags=["mcp"])


class PromptGroupOut(BaseModel):
    id: str  # pentest, fix, packages, monitoring, write, compliance
    label: str


class PromptTaskOut(BaseModel):
    id: str
    title: str


class AgentPromptOut(BaseModel):
    # Also its MCP prompt name.
    id: str
    title: str
    group: str
    # "1" to "6", the pen-test specialists "4a" to "4f"; None outside the chain.
    step: str | None
    # One line on what it does; what it hands on (chain steps only, else "").
    job: str
    hands_on: str
    # True when it only works with SecFlash (the pen-test chain, the monitoring prompts that read
    # SecFlash's own history); False when it works on its own.
    needs_secflash: bool
    # "group:value", such as "target:web" or "stack:nextjs".
    tags: list[str]
    tasks: list[PromptTaskOut]
    # The SecFlash tools it calls.
    needs: list[str]
    # The json block its Hand-over section shows; "" when it has none.
    handover_example: str
    # Files that make a client follow it by itself (check as you write); else empty.
    setup: list[str]
    # Where its text lives in the repo.
    file: str
    # What the MCP server serves for it.
    text: str


class AgentPromptsOut(BaseModel):
    groups: list[PromptGroupOut]
    prompts: list[AgentPromptOut]


@router.get("", response_model=AgentPromptsOut)
def list_prompts(_: User = Depends(current_user)) -> AgentPromptsOut:
    return AgentPromptsOut.model_validate(served.prompts_out())
