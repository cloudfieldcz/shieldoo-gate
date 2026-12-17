"""Tests for llm_params and the chat-completion kwargs every LLM call site sends.

Reasoning models (gpt-6-luna, and gpt-5.x when reasoning_effort is set) reject
any non-default `temperature`, so no call site may send it. `reasoning_effort`
is opt-in via AI_SCANNER_REASONING_EFFORT.
"""

import json
import logging
import os
import sys
import types
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ai_scanner  # noqa: E402
import ai_triage  # noqa: E402
import diff_scanner  # noqa: E402
import llm_params  # noqa: E402
import vuln_drafter  # noqa: E402


# --- llm_params.completion_params -------------------------------------------

class TestCompletionParams:
    def test_completion_params_no_effort_env_omits_reasoning_effort(self, monkeypatch):
        monkeypatch.delenv("AI_SCANNER_REASONING_EFFORT", raising=False)
        params = llm_params.completion_params(2048)
        assert params == {"max_completion_tokens": 2048}

    def test_completion_params_json_mode_sets_response_format(self, monkeypatch):
        monkeypatch.delenv("AI_SCANNER_REASONING_EFFORT", raising=False)
        params = llm_params.completion_params(4096, json_mode=True)
        assert params == {"max_completion_tokens": 4096, "response_format": {"type": "json_object"}}

    def test_completion_params_never_sends_temperature(self, monkeypatch):
        monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", "low")
        assert "temperature" not in llm_params.completion_params(100, json_mode=True)

    @pytest.mark.parametrize("value", ["none", "minimal", "low", "medium", "high", "xhigh"])
    def test_completion_params_valid_effort_is_sent(self, monkeypatch, value):
        monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", value)
        assert llm_params.completion_params(100)["reasoning_effort"] == value

    def test_completion_params_effort_is_normalised(self, monkeypatch):
        monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", "  LOW ")
        assert llm_params.completion_params(100)["reasoning_effort"] == "low"

    def test_completion_params_empty_effort_omitted(self, monkeypatch):
        monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", "")
        assert "reasoning_effort" not in llm_params.completion_params(100)

    def test_completion_params_invalid_effort_omitted_and_warned(self, monkeypatch, caplog):
        monkeypatch.setattr(llm_params, "_warned_invalid_efforts", set())
        monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", "turbo")
        with caplog.at_level(logging.WARNING):
            params = llm_params.completion_params(100)
        assert "reasoning_effort" not in params
        assert "turbo" in caplog.text


    def test_completion_params_invalid_effort_warns_only_once(self, monkeypatch, caplog):
        monkeypatch.setattr(llm_params, "_warned_invalid_efforts", set())
        monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", "turbo")
        with caplog.at_level(logging.WARNING):
            for _ in range(5):
                llm_params.completion_params(100)
        assert sum("turbo" in r.getMessage() for r in caplog.records) == 1


# --- default model ------------------------------------------------------------

def test_build_client_default_deployment_is_gpt_6_luna(monkeypatch):
    for k in ("AI_SCANNER_MODEL", "AI_SCANNER_AZURE_DEPLOYMENT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AI_SCANNER_PROVIDER", "azure_openai")
    monkeypatch.setenv("AI_SCANNER_AZURE_ENDPOINT", "https://example.invalid")
    monkeypatch.setenv("AI_SCANNER_API_KEY", "test")
    _, model = ai_scanner._build_client()
    assert model == "gpt-6-luna"


# --- call sites -----------------------------------------------------------------

def _fake_client(content, finish_reason="stop"):
    captured = {}
    resp = types.SimpleNamespace(
        choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=content), finish_reason=finish_reason)],
        usage=types.SimpleNamespace(
            total_tokens=4142, prompt_tokens=46, completion_tokens=4096,
            completion_tokens_details=types.SimpleNamespace(reasoning_tokens=4096),
        ),
    )

    async def fake_create(**kwargs):
        captured.update(kwargs)
        return resp

    client = MagicMock()
    client.chat.completions.create = AsyncMock(side_effect=fake_create)
    return client, captured


VERDICT = json.dumps({"verdict": "CLEAN", "confidence": 0.9, "findings": [], "explanation": "ok"})


@pytest.fixture
def effort_low(monkeypatch):
    monkeypatch.setenv("AI_SCANNER_REASONING_EFFORT", "low")


@pytest.mark.asyncio
async def test_ai_scanner_call_llm_sends_reasoning_params_without_temperature(monkeypatch, effort_low):
    client, captured = _fake_client(VERDICT)
    monkeypatch.setattr(ai_scanner, "_client", client)
    monkeypatch.setattr(ai_scanner, "_model", "gpt-6-luna")
    out = await ai_scanner._call_llm("Package: x 1.0 (ecosystem: pypi)")
    assert out["verdict"] == "CLEAN"
    assert "temperature" not in captured
    assert captured["reasoning_effort"] == "low"
    assert captured["response_format"] == {"type": "json_object"}
    assert captured["max_completion_tokens"] >= 4096


@pytest.mark.asyncio
async def test_ai_scanner_call_llm_empty_content_returns_unknown(monkeypatch):
    client, _ = _fake_client(None)
    monkeypatch.setattr(ai_scanner, "_client", client)
    out = await ai_scanner._call_llm("Package: x 1.0 (ecosystem: pypi)")
    assert out["verdict"] == "UNKNOWN"
    assert "empty content" in out["explanation"]


@pytest.mark.asyncio
async def test_ai_scanner_empty_content_logs_warning_with_finish_reason_and_usage(monkeypatch, caplog):
    client, _ = _fake_client(None, finish_reason="length")
    monkeypatch.setattr(ai_scanner, "_client", client)
    with caplog.at_level(logging.WARNING):
        out = await ai_scanner._call_llm("Package: x 1.0 (ecosystem: pypi)")
    assert out["verdict"] == "UNKNOWN"
    msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("finish_reason=length" in m and "completion_tokens=4096" in m and "reasoning_tokens=4096" in m
               for m in msgs), msgs


@pytest.mark.asyncio
async def test_diff_scanner_empty_content_logs_warning_with_finish_reason_and_usage(monkeypatch, caplog):
    client, _ = _fake_client(None, finish_reason="length")
    monkeypatch.setattr(ai_scanner, "_client", client)
    with caplog.at_level(logging.WARNING):
        out = await diff_scanner._call_llm("<diff></diff>", "abc123")
    assert out["verdict"] == "UNKNOWN"
    assert "finish_reason=length" in out["explanation"]
    msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("finish_reason=length" in m and "reasoning_tokens=4096" in m for m in msgs), msgs


@pytest.mark.asyncio
async def test_diff_scanner_call_llm_sends_reasoning_params_without_temperature(monkeypatch, effort_low):
    client, captured = _fake_client(VERDICT)
    monkeypatch.setattr(ai_scanner, "_client", client)
    monkeypatch.setattr(ai_scanner, "_model", "gpt-6-luna")
    out = await diff_scanner._call_llm("<diff></diff>", "abc123")
    assert out["verdict"] == "CLEAN"
    assert "temperature" not in captured
    assert captured["reasoning_effort"] == "low"
    assert captured["response_format"] == {"type": "json_object"}
    assert captured["max_completion_tokens"] >= 4096


@pytest.mark.asyncio
async def test_ai_triage_sends_reasoning_params_without_temperature(effort_low):
    client, captured = _fake_client(json.dumps({"decision": "ALLOW", "confidence": 0.8, "explanation": "x"}))
    req = types.SimpleNamespace(ecosystem="pypi", name="requests", version="2.31.0", findings=[])
    out = await ai_triage.triage(req, client, "gpt-6-luna")
    assert out["decision"] == "ALLOW"
    assert "temperature" not in captured
    assert captured["reasoning_effort"] == "low"
    assert captured["max_completion_tokens"] >= 2048


@pytest.mark.asyncio
async def test_ai_triage_empty_content_quarantines():
    client, _ = _fake_client(None)
    req = types.SimpleNamespace(ecosystem="pypi", name="requests", version="2.31.0", findings=[])
    out = await ai_triage.triage(req, client, "gpt-6-luna")
    assert out["decision"] == "QUARANTINE"


@pytest.mark.asyncio
async def test_vuln_drafter_sends_reasoning_params_without_temperature(effort_low):
    client, captured = _fake_client(json.dumps({"reason": "Not reachable from our call sites."}))
    req = types.SimpleNamespace(ecosystem="npm", package_name="lodash", package_version="4.17.20",
                                cve_id="CVE-2021-23337", cve_summary="cmd injection")
    out = await vuln_drafter.draft(req, client, "gpt-6-luna")
    assert out["reason"]
    assert "temperature" not in captured
    assert captured["reasoning_effort"] == "low"
    assert captured["max_completion_tokens"] >= 1024
