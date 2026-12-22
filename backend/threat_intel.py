from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv

logger = logging.getLogger("shieldcheck")

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

VT_BASE_URL = "https://www.virustotal.com/api/v3"
CLOUDFLARE_DNS_URL = "https://security.cloudflare-dns.com/dns-query"

_POLL_ATTEMPTS = 3
_POLL_DELAY_SECONDS = 2
_REQUEST_TIMEOUT = 15.0


def _vt_result(stats: dict[str, int], engines: dict[str, Any], cached: bool) -> dict[str, Any]:
    malicious = stats.get("malicious", 0)
    total = sum(stats.values())
    return {
        "vt_score": (malicious + stats.get("suspicious", 0)) / total if total else 0.0,
        "vt_malicious": malicious,
        "vt_total": total,
        "vt_cached": cached,
        "vt_google_flagged": any(
            name.startswith("Google Safe") and verdict.get("category") == "malicious"
            for name, verdict in engines.items()
        ),
    }


async def check_virustotal(url: str) -> dict[str, Any]:
    """
    Uses VirusTotal's existing report when there is one. A fresh analysis takes
    longer than a visitor will wait, so it is only requested for unseen links.
    """
    try:
        if not VIRUSTOTAL_API_KEY:
            raise RuntimeError("VIRUSTOTAL_API_KEY is not set")

        headers = {"x-apikey": VIRUSTOTAL_API_KEY}

        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT) as client:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            report_resp = await client.get(f"{VT_BASE_URL}/urls/{url_id}", headers=headers)
            if report_resp.status_code != 404:
                report_resp.raise_for_status()
                report = report_resp.json()["data"]["attributes"]
                if sum(report["last_analysis_stats"].values()):
                    return _vt_result(
                        report["last_analysis_stats"],
                        report.get("last_analysis_results", {}),
                        cached=True,
                    )

            submit_resp = await client.post(
                f"{VT_BASE_URL}/urls",
                headers=headers,
                data={"url": url},
            )
            submit_resp.raise_for_status()
            analysis_id = submit_resp.json()["data"]["id"]

            data = None
            for attempt in range(_POLL_ATTEMPTS):
                analysis_resp = await client.get(
                    f"{VT_BASE_URL}/analyses/{analysis_id}",
                    headers=headers,
                )
                analysis_resp.raise_for_status()
                data = analysis_resp.json()
                status = data["data"]["attributes"]["status"]
                if status != "completed" and attempt < _POLL_ATTEMPTS - 1:
                    await asyncio.sleep(_POLL_DELAY_SECONDS)
                    continue
                break

            analysis = data["data"]["attributes"]
            return _vt_result(analysis["stats"], analysis.get("results", {}), cached=False)
    except Exception as e:
        # Exception text can contain request details, so only its type is logged.
        logger.warning("VirusTotal check failed: %s", type(e).__name__)
        return {
            "vt_score": 0.0,
            "vt_malicious": 0,
            "vt_total": 0,
            "vt_error": "unavailable",
        }


async def check_cloudflare(url: str) -> dict[str, Any]:
    """
    Cloudflare's security resolver answers 0.0.0.0 for hosts it blocks as malware
    or phishing. It is free, needs no key, and only ever sees the host name.
    """
    try:
        host = (urlsplit(url).hostname or "").encode("idna").decode()
        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT) as client:
            resp = await client.get(
                CLOUDFLARE_DNS_URL,
                params={"name": host, "type": "A"},
                headers={"accept": "application/dns-json"},
            )
            resp.raise_for_status()
            data = resp.json()

        answers = [answer.get("data") for answer in data.get("Answer", [])]
        # A bare IP address has no name to look up, so "no such name" says nothing about it.
        if data["Status"] not in (0, 3) or _is_ip(host):
            raise RuntimeError("no usable DNS answer")
        return {"cf_blocked": "0.0.0.0" in answers}
    except Exception as e:
        logger.warning("Cloudflare check failed: %s", type(e).__name__)
        return {"cf_blocked": False, "cf_error": "unavailable"}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
