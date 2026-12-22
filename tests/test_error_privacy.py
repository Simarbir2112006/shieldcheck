"""A failing outside service must not leak the API key to the visitor."""

import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

import threat_intel  # noqa: E402


@pytest.mark.asyncio
async def test_errors_do_not_leak_api_keys(monkeypatch):
    real_client = httpx.AsyncClient
    monkeypatch.setattr(threat_intel, "SAFE_BROWSING_API_KEY", "secret-test-key")
    monkeypatch.setattr(threat_intel, "VIRUSTOTAL_API_KEY", "secret-test-key")
    monkeypatch.setattr(
        threat_intel.httpx,
        "AsyncClient",
        lambda **_: real_client(
            transport=httpx.MockTransport(lambda request: httpx.Response(403))
        ),
    )

    google = await threat_intel.check_safe_browsing("https://example.com")
    virustotal = await threat_intel.check_virustotal("https://example.com")

    assert google == {"sb_flagged": False, "sb_error": "unavailable"}
    assert virustotal["vt_error"] == "unavailable"
    assert "secret-test-key" not in str(google) + str(virustotal)
