"""Shared chat-completion parameters for every LLM call site.

Model-agnostic on purpose:
- `temperature` is never sent. Reasoning models (gpt-6-luna; gpt-5.x when
  reasoning_effort is set) reject any non-default value with HTTP 400.
- `reasoning_effort` is opt-in via AI_SCANNER_REASONING_EFFORT. Empty or
  unset means the parameter is omitted and the deployment default applies.
  Invalid values are logged and ignored rather than turning every LLM call
  into a 400.

Reads the environment on every call (cheap) so a bridge restart or test
monkeypatch picks up changes without re-importing.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

REASONING_EFFORT_ENV = "AI_SCANNER_REASONING_EFFORT"
# Union of values accepted by current OpenAI reasoning models. Not every model
# accepts every value (gpt-6-luna rejects "minimal"); the operator picks one
# the deployment supports.
VALID_REASONING_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh"})


def reasoning_effort() -> str | None:
    """Return the configured reasoning effort, or None when it should be omitted."""
    raw = os.environ.get(REASONING_EFFORT_ENV, "").strip().lower()
    if not raw:
        return None
    if raw not in VALID_REASONING_EFFORTS:
        logger.warning("llm_params: ignoring invalid %s=%r (valid: %s)",
                       REASONING_EFFORT_ENV, raw, ", ".join(sorted(VALID_REASONING_EFFORTS)))
        return None
    return raw


def completion_params(max_completion_tokens: int, *, json_mode: bool = False) -> dict:
    """Build the kwargs shared by all chat.completions.create calls.

    max_completion_tokens covers reasoning + visible output tokens, so call
    sites must size it with headroom for reasoning.
    """
    params: dict = {"max_completion_tokens": max_completion_tokens}
    if json_mode:
        params["response_format"] = {"type": "json_object"}
    effort = reasoning_effort()
    if effort is not None:
        params["reasoning_effort"] = effort
    return params
