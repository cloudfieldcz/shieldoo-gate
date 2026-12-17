"""The bridge must start without AI credentials.

openai 3.x raises "Missing credentials" when a client is built with an empty
api_key. ai_scanner used to build its client at import time, and main.py
imports diff_scanner -> ai_scanner unconditionally, so an empty
AI_SCANNER_API_KEY crashed the whole bridge (GuardDog included) at startup.
No test here makes an LLM call.
"""

import asyncio
import os
import subprocess
import sys
import types

import pytest

BRIDGE_DIR = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, BRIDGE_DIR)

import ai_scanner  # noqa: E402
import diff_scanner  # noqa: E402

LLM_MODULES = ["ai_scanner", "diff_scanner", "ai_triage", "vuln_drafter", "llm_params", "main"]


def _env_without_ai_key(**extra):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AI_SCANNER_", "OPENAI_", "AZURE_OPENAI_"))}
    env["AI_SCANNER_API_KEY"] = ""
    env.update(extra)
    return env


@pytest.mark.parametrize("ai_enabled", ["false", "true"])
def test_import_llm_modules_empty_key_does_not_raise(ai_enabled):
    """Importing every module that touches the LLM client must not build one."""
    code = (
        "import importlib, sys\n"
        f"for m in {LLM_MODULES!r}:\n"
        "    importlib.import_module(m)\n"
        "import ai_scanner\n"
        "assert ai_scanner._client is None, 'client built at import time'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=BRIDGE_DIR,
        env=_env_without_ai_key(AI_SCANNER_ENABLED=ai_enabled),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr


def test_ai_scan_no_client_returns_unknown(monkeypatch):
    monkeypatch.setattr(ai_scanner, "_client", None)
    result = asyncio.run(ai_scanner._call_llm("anything"))
    assert result["verdict"] == "UNKNOWN"
    assert "not configured" in result["explanation"]


def test_diff_scan_no_client_returns_unknown(monkeypatch):
    monkeypatch.setattr(ai_scanner, "_client", None)
    result = asyncio.run(diff_scanner._call_llm("anything", "v1"))
    assert result["verdict"] == "UNKNOWN"
    assert "not configured" in result["explanation"]


def test_build_client_empty_key_raises_clear_error(monkeypatch):
    for k in list(os.environ):
        if k.startswith(("OPENAI_", "AZURE_OPENAI_")):
            monkeypatch.delenv(k)
    monkeypatch.setenv("AI_SCANNER_API_KEY", "")
    with pytest.raises(RuntimeError, match="AI_SCANNER_API_KEY"):
        ai_scanner._build_client()


def test_servicer_ai_enabled_empty_key_reports_ai_unavailable(monkeypatch):
    """AI on but no key: the servicer starts, GuardDog works, AI reports not enabled."""
    import main

    for k in list(os.environ):
        if k.startswith(("OPENAI_", "AZURE_OPENAI_")):
            monkeypatch.delenv(k)
    monkeypatch.setenv("AI_SCANNER_API_KEY", "")
    monkeypatch.setattr(main, "AI_SCANNER_ENABLED", True)

    servicer = main.ScannerBridgeServicer()

    assert servicer._ai_scanner is None
    req = types.SimpleNamespace(artifact_id="npm:x:1", ecosystem="npm", name="x",
                                version="1", local_path="/nonexistent")
    resp = servicer.ScanArtifactAI(req, None)
    assert resp.verdict == "UNKNOWN"
    assert resp.explanation == "AI scanner not enabled"
