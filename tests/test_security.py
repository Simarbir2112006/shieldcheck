"""Offline checks for input limits, secret handling and fail-closed scoring."""

import csv
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

import heuristics  # noqa: E402
import llm_analysis  # noqa: E402
import main  # noqa: E402
import threat_intel  # noqa: E402

VT_CLEAN = {"vt_score": 0.0, "vt_malicious": 0, "vt_total": 90, "vt_cached": True}
VT_DOWN = {"vt_score": 0.0, "vt_malicious": 0, "vt_total": 0, "vt_error": "unavailable"}
CF_CLEAN = {"cf_blocked": False}
CF_DOWN = {**CF_CLEAN, "cf_error": "unavailable"}
LLM_CLEAN = {"llm_score": 0.0, "llm_signals": [], "llm_summary": "Fine."}
LLM_DOWN = {**LLM_CLEAN, "llm_error": "unavailable"}


@pytest.fixture(autouse=True)
def isolated_state(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "SCAN_LOG_PATH", tmp_path / "scan_log.csv")
    main._scan_times.clear()


@pytest.fixture
def layers(monkeypatch):
    def set_layers(heur=0.01, vt=VT_CLEAN, cf=CF_CLEAN, llm=LLM_CLEAN):
        predict = MagicMock(return_value={"score": heur, "features": {}, "top_signals": []})
        monkeypatch.setattr(heuristics, "predict", predict)
        monkeypatch.setattr(threat_intel, "check_virustotal", AsyncMock(return_value=vt))
        monkeypatch.setattr(threat_intel, "check_cloudflare", AsyncMock(return_value=cf))
        monkeypatch.setattr(llm_analysis, "analyze", AsyncMock(return_value=llm))

    set_layers()
    return set_layers


async def post(body, **kwargs):
    transport = httpx.ASGITransport(app=main.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/scan", json=body, **kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "layer_args, email, verdict",
    [
        ({}, None, "safe"),
        ({"cf": {"cf_blocked": True}}, None, "dangerous"),
        ({"vt": {**VT_CLEAN, "vt_malicious": 1, "vt_google_flagged": True}}, None, "dangerous"),
        ({"vt": {**VT_CLEAN, "vt_malicious": 5, "vt_score": 0.05}}, None, "dangerous"),
        ({"vt": {**VT_CLEAN, "vt_malicious": 1, "vt_score": 0.01}}, None, "suspicious"),
        ({"vt": VT_DOWN}, None, "safe"),
        ({"vt": VT_DOWN, "heur": 0.99}, None, "suspicious"),
        ({"vt": VT_DOWN, "cf": CF_DOWN}, None, "suspicious"),
        ({"llm": LLM_DOWN}, "Pay now", "suspicious"),
    ],
)
async def test_verdict_rules(layers, layer_args, email, verdict):
    layers(**layer_args)
    data = (await post({"url": "https://example.com", "email_text": email})).json()
    assert data["verdict"] == verdict


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    ["", "   ", "javascript://example.com/%0aalert(1)", "file:///etc/passwd", "hello there",
     "http://", "http://[::1", "http://example.com:99999", "word", "https://a.com/" + "a" * 2048],
)
async def test_rejects_bad_urls(layers, url):
    assert (await post({"url": url})).status_code == 422


@pytest.mark.asyncio
async def test_accepts_bare_domain(layers):
    assert (await post({"url": " example.com/pay "})).json()["url"] == "http://example.com/pay"


@pytest.mark.asyncio
async def test_rejects_oversized_input(layers):
    assert (await post({"url": "a.com", "email_text": "x" * 20_001})).status_code == 422
    assert (await post({"url": "a.com", "email_text": "x" * 200_000})).status_code == 413


@pytest.mark.asyncio
async def test_rate_limits(layers):
    codes = [(await post({"url": "a.com"})).status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]

    main._scan_times.clear()
    codes = [
        (await post({"url": "a.com"}, headers={"cf-connecting-ip": f"10.0.0.{i}"})).status_code
        for i in range(61)
    ]
    assert codes == [200] * 60 + [429]


@pytest.mark.asyncio
async def test_cors_allows_only_known_sites(layers):
    good = await post({"url": "a.com"}, headers={"origin": "https://shieldcheck-lime.vercel.app"})
    bad = await post({"url": "a.com"}, headers={"origin": "https://evil.example"})
    assert good.headers["access-control-allow-origin"] == "https://shieldcheck-lime.vercel.app"
    assert "access-control-allow-origin" not in bad.headers


@pytest.mark.asyncio
async def test_crash_returns_generic_error(layers, monkeypatch):
    monkeypatch.setattr(heuristics, "predict", MagicMock(side_effect=RuntimeError("secret path")))
    resp = await post({"url": "a.com"})
    assert resp.status_code == 500
    assert "secret" not in resp.text


@pytest.mark.asyncio
async def test_log_drops_query_and_credentials(layers):
    await post({"url": "https://user:pw@example.com/reset?token=abc#frag"})
    with open(main.SCAN_LOG_PATH, newline="") as f:
        assert next(csv.DictReader(f))["url"] == "https://example.com/reset"


@pytest.mark.asyncio
async def test_api_keys_never_reach_the_response(monkeypatch):
    monkeypatch.setattr(threat_intel, "VIRUSTOTAL_API_KEY", "SECRETKEY")

    def refuse(request):
        assert "SECRETKEY" not in str(request.url)
        return httpx.Response(400, request=request)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        threat_intel.httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(refuse), **kw),
    )
    results = [
        await threat_intel.check_cloudflare("https://example.com"),
        await threat_intel.check_virustotal("https://example.com"),
    ]
    assert "SECRETKEY" not in str(results)
    assert results[0]["cf_error"] == results[1]["vt_error"] == "unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize("known", [True, False])
async def test_virustotal_prefers_the_existing_report(monkeypatch, known):
    stats = {"malicious": 5, "suspicious": 1, "harmless": 84, "undetected": 0}
    calls = []

    def reply(request):
        calls.append(request.method)
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "a1"}}, request=request)
        if "/analyses/" in request.url.path:
            body = {"data": {"attributes": {"status": "completed", "stats": stats}}}
            return httpx.Response(200, json=body, request=request)
        engines = {"Google Safebrowsing": {"category": "malicious"}}
        body = {"data": {"attributes": {"last_analysis_stats": stats, "last_analysis_results": engines}}}
        return httpx.Response(200 if known else 404, json=body, request=request)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(threat_intel, "VIRUSTOTAL_API_KEY", "k")
    monkeypatch.setattr(
        threat_intel.httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(reply), **kw),
    )
    result = await threat_intel.check_virustotal("https://example.com")
    assert (result["vt_malicious"], result["vt_total"]) == (5, 90)
    assert result["vt_google_flagged"] is known
    assert calls == (["GET"] if known else ["GET", "POST", "GET"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url, dns, expected",
    [
        ("https://a.com/x", {"Status": 0, "Answer": [{"data": "0.0.0.0"}]}, {"cf_blocked": True}),
        ("https://a.com/x", {"Status": 0, "Answer": [{"data": "1.2.3.4"}]}, {"cf_blocked": False}),
        ("https://a.com/x", {"Status": 3}, {"cf_blocked": False}),
        ("https://a.com/x", {"Status": 2}, CF_DOWN),
        ("http://1.2.3.4/x", {"Status": 3}, CF_DOWN),
    ],
)
async def test_cloudflare_answers(monkeypatch, url, dns, expected):
    def reply(request):
        assert "/x" not in str(request.url)  # only the host name is shared
        return httpx.Response(200, json=dns, request=request)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        threat_intel.httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(reply), **kw),
    )
    assert await threat_intel.check_cloudflare(url) == expected


def test_llm_output_is_validated():
    parsed = llm_analysis._parse_response(
        '{"llm_score": 0.9, "llm_signals": ["impersonation", "=cmd()"], "llm_summary": "x"}'
    )
    assert parsed["llm_signals"] == ["impersonation"]
    for bad in ("NaN", "7", "-1"):
        with pytest.raises(ValueError):
            llm_analysis._parse_response(
                f'{{"llm_score": {bad}, "llm_signals": [], "llm_summary": ""}}'
            )


def test_credentials_in_url_do_not_hide_the_host():
    assert heuristics.extract_features("http://google.com:x@1.2.3.4/")["has_ip_address"] == 1


@pytest.mark.parametrize(
    "url, owner",
    [
        ("https://hdfcbank.com.kyc-verify.top/login", "kyc-verify.top"),
        ("https://www.onlinesbi.co.in/", "onlinesbi.co.in"),
        ("https://fake-bank.vercel.app/", "fake-bank.vercel.app"),
        ("http://google.com@1.2.3.4/", "1.2.3.4"),
    ],
)
def test_link_owner(url, owner):
    assert heuristics.link_owner(url) == owner
