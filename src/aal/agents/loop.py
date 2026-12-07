"""A manual Claude tool-use loop shared by every agent.

Manual rather than the SDK tool runner because each call must pass the gateway (scope, tenant,
budget, sanitizing, audit), usage must be charged to a tenant budget between turns, and some
local tools end the run (the `submit_*` tools that return structured output).

Outcomes are explicit so the orchestrator can fail safe:
  submitted         the agent called its submit tool with schema-valid input
  end_turn          the agent stopped without submitting (treated as inconclusive)
  refusal           the model declined; escalate to a human rather than retry elsewhere
  max_steps         ran out of turns
  budget_exhausted  the tenant's token budget is spent
  error             API error after the SDK's own retries
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import anthropic

from aal.agents.budget import TenantTokenBudget
from aal.agents.gateway import Gateway

DEFAULT_MODEL = os.environ.get("AAL_AGENT_MODEL", "claude-opus-5-5")
LocalHandler = Callable[[dict], Awaitable[str]]


@dataclass
class LocalTool:
    schema: dict  # Anthropic tool definition
    handler: LocalHandler | None = None  # None: this is the submit tool


@dataclass
class AgentResult:
    agent: str
    outcome: str
    submission: dict | None = None
    steps: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    trace: list[dict] = field(default_factory=list)


@dataclass
class Agent:
    name: str
    system: str
    client: Any  # anthropic.AsyncAnthropic, or a fake in tests
    budget: TenantTokenBudget
    budget_key: str
    gateway: Gateway | None = None
    local_tools: dict[str, LocalTool] = field(default_factory=dict)
    submit_tool: str | None = None
    model: str = DEFAULT_MODEL
    max_steps: int = 20
    max_tokens: int = 16_000
    effort: str = "medium"

    def _tools(self) -> list[dict]:
        tools = [t.schema for t in self.local_tools.values()]
        if self.gateway:
            tools += self.gateway.anthropic_tools()
        return tools

    async def run(self, user_content: str) -> AgentResult:
        res = AgentResult(self.name, "max_steps")
        messages: list[dict] = [{"role": "user", "content": user_content}]
        tools = self._tools()
        for step in range(self.max_steps):
            if not self.budget.allow(self.budget_key):
                res.outcome = "budget_exhausted"
                break
            res.steps = step + 1
            try:
                response = await self.client.messages.create(
                    model=self.model, max_tokens=self.max_tokens, system=self.system,
                    tools=tools, messages=messages,
                    output_config={"effort": self.effort},
                    cache_control={"type": "ephemeral"},
                )
            except anthropic.APIStatusError as exc:
                res.outcome = "error"
                res.trace.append({"step": step, "error": f"API {exc.status_code}"})
                break
            except anthropic.APIConnectionError:
                res.outcome = "error"
                res.trace.append({"step": step, "error": "connection"})
                break

            u = response.usage
            res.input_tokens += u.input_tokens
            res.output_tokens += u.output_tokens
            res.cache_read_tokens += getattr(u, "cache_read_input_tokens", 0) or 0
            self.budget.charge(self.budget_key, u.input_tokens + u.output_tokens)

            if response.stop_reason == "refusal":
                res.outcome = "refusal"
                break
            if response.stop_reason == "max_tokens":
                res.outcome = "error"
                res.trace.append({"step": step, "error": "max_tokens"})
                break

            # Pass the whole assistant turn back unchanged (thinking blocks included).
            messages.append({"role": "assistant", "content": response.content})
            tool_uses = [b for b in response.content if b.type == "tool_use"]
            if not tool_uses:
                res.outcome = "end_turn"
                break

            results, submitted = [], False
            for tu in tool_uses:
                res.tool_calls += 1
                res.trace.append({"step": step, "tool": tu.name, "input": tu.input})
                if tu.name == self.submit_tool:
                    res.submission = dict(tu.input)
                    submitted = True
                    text, is_error = "submitted", False
                elif tu.name in self.local_tools and self.local_tools[tu.name].handler:
                    text, is_error = await self.local_tools[tu.name].handler(dict(tu.input)), False
                elif self.gateway:
                    text, is_error = await self.gateway.call(tu.name, dict(tu.input))
                else:
                    text, is_error = '{"error": "unknown tool"}', True
                results.append({"type": "tool_result", "tool_use_id": tu.id, "content": text,
                                **({"is_error": True} if is_error else {})})
            if submitted:
                res.outcome = "submitted"
                break
            messages.append({"role": "user", "content": results})
        return res
