from __future__ import annotations

import asyncio
import base64
import logging
import os
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

logger = logging.getLogger("shieldcheck")

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")

VT_BASE_URL = "https://www.virustotal.com/api/v3"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

_POLL_ATTEMPTS = 3
_POLL_DELAY_SECONDS = 2
_REQUEST_TIMEOUT = 15.0


def _vt_result(stats: dict[str, int], cached: bool) -> dict[str, Any]:
    malicious = stats.get("malicious", 0)
    total = sum(stats.values())
    return {
        "vt_score": (malicious + stats.get("suspicious", 0)) / total if total else 0.0,
        "vt_malicious": malicious,
        "vt_total": total,
        "vt_cached": cached,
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
                stats = report_resp.json()["data"]["attributes"]["last_analysis_stats"]
                if sum(stats.values()):
                    return _vt_result(stats, cached=True)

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

            return _vt_result(data["data"]["attributes"]["stats"], cached=False)
    except Exception as e:
        # Exception text can contain request details, so only its type is logged.
        logger.warning("VirusTotal check failed: %s", type(e).__name__)
        return {
            "vt_score": 0.0,
            "vt_malicious": 0,
            "vt_total": 0,
            "vt_error": "unavailable",
        }


async def check_safe_browsing(url: str) -> dict[str, Any]:
    try:
        if not SAFE_BROWSING_API_KEY:
            raise RuntimeError("SAFE_BROWSING_API_KEY is not set")

        body = {
            "client": {"clientId": "shieldcheck", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT) as client:
            resp = await client.post(
                SAFE_BROWSING_URL,
                headers={"x-goog-api-key": SAFE_BROWSING_API_KEY},
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()

        matches = data.get("matches", [])
        if matches:
            return {"sb_flagged": True, "sb_threat_type": matches[0].get("threatType")}
        return {"sb_flagged": False, "sb_threat_type": None}
    except Exception as e:
        logger.warning("Safe Browsing check failed: %s", type(e).__name__)
        return {"sb_flagged": False, "sb_threat_type": None, "sb_error": "unavailable"}
