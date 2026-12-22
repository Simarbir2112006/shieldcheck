from __future__ import annotations

import csv
import logging
import os
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

import scanner

logger = logging.getLogger("shieldcheck")

app = FastAPI(title="ShieldCheck")

SCAN_LOG_PATH = Path(__file__).resolve().parent / "scan_log.csv"
SCAN_LOG_FIELDS = [
    "timestamp",
    "url",
    "email_provided",
    "score",
    "verdict",
    "heuristics_score",
    "vt_malicious",
    "vt_total",
    "sb_flagged",
    "llm_score",
    "llm_signals",
    "detection_note",
]

MAX_BODY_BYTES = 128_000
RATE_WINDOW_SECONDS = 60
RATE_LIMIT_PER_CLIENT = 10
RATE_LIMIT_GLOBAL = 60

# shortcut: counters live in this process, move to Redis when running more than one instance.
_scan_times: dict[str, deque[float]] = {}


def _over_limit(key: str, limit: int, now: float) -> bool:
    times = _scan_times.setdefault(key, deque())
    while times and now - times[0] >= RATE_WINDOW_SECONDS:
        times.popleft()
    if len(times) >= limit:
        return True
    times.append(now)
    return False


def _rate_limited(client: str) -> bool:
    now = time.monotonic()
    for key in [k for k, v in _scan_times.items() if not v or now - v[-1] >= RATE_WINDOW_SECONDS]:
        del _scan_times[key]
    # The client address can be spoofed, so the global cap is what protects the API quotas.
    return _over_limit(f"client:{client}", RATE_LIMIT_PER_CLIENT, now) or _over_limit(
        "global", RATE_LIMIT_GLOBAL, now
    )


@app.middleware("http")
async def guard(request: Request, call_next):
    response = None
    if request.method == "POST":
        length = request.headers.get("content-length", "")
        if not length.isdigit():
            response = JSONResponse({"detail": "Content-Length is required."}, 411)
        elif int(length) > MAX_BODY_BYTES:
            response = JSONResponse({"detail": "That message is too long to scan."}, 413)
        elif request.url.path == "/scan":
            # Render sits behind Cloudflare, which sets this header.
            client = request.headers.get("cf-connecting-ip") or (
                request.client.host if request.client else "unknown"
            )
            if _rate_limited(client):
                logger.warning("scan rate limit hit")
                response = JSONResponse(
                    {"detail": "Too many scans. Wait a minute and try again."},
                    429,
                    headers={"Retry-After": str(RATE_WINDOW_SECONDS)},
                )
    if response is None:
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("unhandled error")
            response = JSONResponse({"detail": "The scan failed. Try again."}, 500)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# Added after the guard so that its error responses also carry CORS headers.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        o.strip()
        for o in (
            os.getenv("ALLOWED_ORIGINS")
            or "https://shieldcheck-lime.vercel.app,http://localhost:5173"
        ).split(",")
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    email_text: str | None = Field(default=None, max_length=20_000)

    @field_validator("url")
    @classmethod
    def _web_address(cls, value: str) -> str:
        value = value.strip()
        if "://" not in value:
            value = "http://" + value
        try:
            parts = urlsplit(value)
            host = parts.hostname or ""
            parts.port  # raises ValueError when out of range
        except ValueError:
            host = ""
        if not host or parts.scheme not in ("http", "https") or any(c.isspace() for c in value):
            raise ValueError("Enter a web address such as https://example.com")
        if "." not in host and ":" not in host:
            raise ValueError("Enter a full web address such as https://example.com")
        return value


def _log_scan(url: str, email_text: str | None, result: dict[str, Any]) -> None:
    try:
        parts = urlsplit(url)
        signals = result["signals"]
        llm = signals.get("llm")
        row = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            # Query strings often carry reset tokens and email addresses, so they are not stored.
            "url": f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}",
            "email_provided": bool(email_text),
            "score": result["score"],
            "verdict": result["verdict"],
            "heuristics_score": signals["heuristics"]["score"],
            "vt_malicious": signals["virustotal"]["vt_malicious"],
            "vt_total": signals["virustotal"]["vt_total"],
            "sb_flagged": signals["safe_browsing"]["sb_flagged"],
            "llm_score": llm["llm_score"] if llm else "",
            "llm_signals": "|".join(llm["llm_signals"]) if llm else "",
            "detection_note": result.get("detection_note", ""),
        }
        file_exists = os.path.exists(SCAN_LOG_PATH)
        with open(SCAN_LOG_PATH, "a", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=SCAN_LOG_FIELDS)
            if not file_exists:
                writer.writeheader()
            writer.writerow(row)
    except Exception:
        logger.exception("could not write the scan log")


@app.post("/scan")
async def scan_endpoint(request: ScanRequest):
    result = await scanner.scan(request.url, request.email_text)
    _log_scan(request.url, request.email_text, result)
    return result


@app.get("/health")
async def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
