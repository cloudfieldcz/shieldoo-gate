"""AI Scanner — LLM-based supply chain security analysis.

Uses a single-pass LLM call (default deployment gpt-6-luna) to analyze extracted install-time scripts
for malicious patterns. Communicates with Azure OpenAI or OpenAI API.
"""

import json
import logging
import os
import pathlib

from openai import AsyncAzureOpenAI, AsyncOpenAI

from extractors import EXTRACTORS
from llm_params import completion_params, describe_empty_response

logger = logging.getLogger(__name__)

MAX_INPUT_CHARS = 128_000  # ~32 000 tokens
# Covers reasoning + visible output tokens (reasoning models spend part of
# the budget before the JSON verdict starts).
MAX_COMPLETION_TOKENS = 4096

PROMPTS_DIR = pathlib.Path(__file__).parent / "prompts"


def _build_client() -> tuple:
    """Build the appropriate OpenAI client based on environment configuration.

    Returns (client, model) tuple. Supports both Azure OpenAI and standard OpenAI.
    Raises RuntimeError when AI_SCANNER_API_KEY is empty: openai 3.x refuses to
    build a client without credentials, so the caller (main.py, at servicer
    start) treats that as "AI unavailable" instead of crashing the bridge.
    """
    provider = os.environ.get("AI_SCANNER_PROVIDER", "azure_openai")
    model = os.environ.get("AI_SCANNER_MODEL", "gpt-6-luna")
    api_key = os.environ.get("AI_SCANNER_API_KEY", "")
    if not api_key:
        raise RuntimeError("AI_SCANNER_API_KEY is empty — AI scanner unavailable")

    if provider == "azure_openai":
        endpoint = os.environ.get("AI_SCANNER_AZURE_ENDPOINT", "")
        deployment = os.environ.get("AI_SCANNER_AZURE_DEPLOYMENT", model)
        api_version = os.environ.get("AI_SCANNER_AZURE_API_VERSION", "2025-04-01-preview")
        client = AsyncAzureOpenAI(
            azure_endpoint=endpoint,
            azure_deployment=deployment,
            api_key=api_key,
            api_version=api_version,
        )
        return client, deployment
    else:
        client = AsyncOpenAI(api_key=api_key)
        return client, model


# Module-level client and model. The client is NOT built at import time:
# main.py imports this module (via diff_scanner) unconditionally, and building
# a client without credentials raises, which would take GuardDog down with it.
# main.ScannerBridgeServicer builds it inside the AI event loop when
# AI_SCANNER_ENABLED=true; until then every LLM call returns UNKNOWN.
_client = None
_model = os.environ.get("AI_SCANNER_MODEL", "gpt-6-luna")

NOT_CONFIGURED = "AI client not configured"


async def scan(request) -> dict:
    """Main entry point called from the gRPC handler.

    Args:
        request: AIScanRequest protobuf message with ecosystem, name, version, local_path.

    Returns:
        dict with verdict, confidence, findings, explanation, model_used, tokens_used.
    """
    extractor = EXTRACTORS.get(request.ecosystem)
    if not extractor:
        return _unknown(f"ecosystem '{request.ecosystem}' not supported for AI analysis")

    original_filename = getattr(request, "original_filename", "") or ""

    try:
        extracted = extractor(request.local_path, original_filename=original_filename)
    except Exception as e:
        logger.error("ai_scanner: extraction failed for %s: %s", request.artifact_id, e)
        return _unknown(f"extraction failed: {e}")

    if not extracted:
        return _clean("no install-time scripts found")

    prompt_content = _build_prompt(request, extracted)
    return await _call_llm(prompt_content)


async def _call_llm(content: str) -> dict:
    """Call the LLM with the extracted content and parse the response."""
    system_prompt_path = PROMPTS_DIR / "security_analyst.txt"
    system_prompt = system_prompt_path.read_text(encoding="utf-8")

    if _client is None:
        return _unknown(NOT_CONFIGURED)

    try:
        resp = await _client.chat.completions.create(
            model=_model,
            **completion_params(MAX_COMPLETION_TOKENS, json_mode=True),
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": content},
            ],
            timeout=40.0,
        )

        raw = resp.choices[0].message.content
        if not raw:
            why = describe_empty_response(resp)
            logger.warning("ai_scanner: LLM returned empty content model=%s %s", _model, why)
            return _unknown(f"LLM returned empty content ({why})")
        parsed = json.loads(raw)
        # Ensure required fields.
        parsed.setdefault("verdict", "UNKNOWN")
        parsed.setdefault("confidence", 0.0)
        parsed.setdefault("findings", [])
        parsed.setdefault("explanation", "")
        parsed["model_used"] = _model
        parsed["tokens_used"] = resp.usage.total_tokens if resp.usage else 0
        return parsed

    except json.JSONDecodeError as e:
        logger.error("ai_scanner: failed to parse LLM response: %s", e)
        return _unknown(f"LLM returned invalid JSON: {e}")
    except Exception as e:
        logger.error("ai_scanner: LLM call failed: %s", e)
        return _unknown(f"LLM call failed: {e}")


def _build_prompt(req, extracted: dict[str, str]) -> str:
    """Build the user prompt from extracted files, respecting token limits."""
    parts = [f"Package: {req.name} {req.version} (ecosystem: {req.ecosystem})\n"]
    total = len(parts[0])

    for filename, content in extracted.items():
        chunk = f"\n=== FILE: {filename} ===\n{content}\n"
        if total + len(chunk) > MAX_INPUT_CHARS:
            remaining = MAX_INPUT_CHARS - total - 100
            if remaining > 0:
                chunk = chunk[:remaining] + "\n[TRUNCATED]"
            else:
                break
        parts.append(chunk)
        total += len(chunk)
        if total >= MAX_INPUT_CHARS:
            break

    return "".join(parts)


def _clean(explanation: str) -> dict:
    return {
        "verdict": "CLEAN",
        "confidence": 0.5,
        "findings": [],
        "explanation": explanation,
        "model_used": "none",
        "tokens_used": 0,
    }


def _unknown(explanation: str) -> dict:
    return {
        "verdict": "UNKNOWN",
        "confidence": 0.0,
        "findings": [],
        "explanation": explanation,
        "model_used": "none",
        "tokens_used": 0,
    }
