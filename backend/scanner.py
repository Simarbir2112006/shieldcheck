from __future__ import annotations

import asyncio
from typing import Any

import heuristics
import llm_analysis
import threat_intel


def _verdict_for(score: float) -> tuple[str, str]:
    if score < 40:
        return "safe", "No strong warning signs found."
    if score < 75:
        return "suspicious", "Proceed with caution. Verify before clicking."
    return "dangerous", "High risk. Do not open. Report this."


async def scan(url: str, email_text: str | None = None) -> dict[str, Any]:
    loop = asyncio.get_running_loop()

    tasks = [
        loop.run_in_executor(None, heuristics.predict, url),
        threat_intel.check_virustotal(url),
        threat_intel.check_cloudflare(url),
    ]
    if email_text:
        tasks.append(llm_analysis.analyze(email_text))

    results = await asyncio.gather(*tasks)
    heuristics_result, vt_result, cf_result = results[0], results[1], results[2]
    llm_result = results[3] if email_text else None

    heuristics_score = heuristics_result["score"]
    vt_score = vt_result["vt_score"]
    cf_blocked = cf_result["cf_blocked"]
    llm_score = llm_result["llm_score"] if llm_result else 0.0

    if email_text and llm_score > 0.60:
        # Strong LLM signal on user-supplied email content is more
        # trustworthy here than threat intel, which have no data on fresh
        # campaigns -- weight the semantic analysis more heavily.
        score = (
            heuristics_score * 0.30
            + vt_score * 0.25
            + (1.0 if cf_blocked else 0.0) * 0.10
            + llm_score * 0.35
        ) * 100
    elif email_text:
        score = (
            heuristics_score * 0.35
            + vt_score * 0.40
            + (1.0 if cf_blocked else 0.0) * 0.15
            + llm_score * 0.10
        ) * 100
    else:
        score = (
            heuristics_score * 0.40
            + vt_score * 0.45
            + (1.0 if cf_blocked else 0.0) * 0.15
        ) * 100

    detection_note = None

    # A strong standalone LLM signal on user-supplied email content floors
    # the score at 40 (minimum "suspicious"), even if the URL itself looks
    # clean and threat intel has nothing on it.
    if email_text and llm_score > 0.85 and score < 40.0:
        score = 40.0
        detection_note = (
            "Strong phishing signals detected in email content. Treat this "
            "email with caution regardless of URL reputation."
        )

    # If both local detection layers strongly agree it's phishing, floor the
    # score at 70 so it's at minimum "suspicious" even without threat intel
    # confirmation. Threat intel data can still push it above 75 into "dangerous".
    # This takes priority over the LLM-alone floor above when both fire.
    if heuristics_score > 0.85 and llm_score > 0.70 and score < 70.0:
        score = 70.0
        detection_note = (
            "Flagged by local ML and LLM analysis. Threat intel has no "
            "data yet (possibly a new campaign)."
        )

    # Confirmed reports outrank the weighted average: 5 of 90 engines is a
    # tiny ratio but strong evidence.
    vt_malicious = vt_result["vt_malicious"]
    if (cf_blocked or vt_result.get("vt_google_flagged") or vt_malicious >= 3) and score < 75.0:
        score = 75.0
        detection_note = "This link is already on a list of known threats."
    elif vt_malicious and score < 40.0:
        score = 40.0
        detection_note = "At least one security engine has reported this link."

    unavailable = []
    if vt_result["vt_total"] == 0:
        unavailable.append("virustotal")
    if "cf_error" in cf_result:
        unavailable.append("cloudflare")
    if llm_result and "llm_error" in llm_result:
        unavailable.append("llm")

    # A check that did not answer is not a clean result, so it can't yield "safe"
    # when the message went unread, the link looks bad, or nobody could vouch for it.
    if score < 40.0 and (
        "llm" in unavailable
        or ("virustotal" in unavailable and heuristics_score > 0.85)
        or {"virustotal", "cloudflare"} <= set(unavailable)
    ):
        score = 40.0
        detection_note = "Some checks could not finish, so we can't call this safe."

    verdict, verdict_message = _verdict_for(score)

    result = {
        "url": url,
        "owner": heuristics.link_owner(url),
        "score": score,
        "verdict": verdict,
        "verdict_message": verdict_message,
        "unavailable": unavailable,
        "signals": {
            "heuristics": heuristics_result,
            "virustotal": vt_result,
            "cloudflare": cf_result,
            "llm": llm_result,
        },
    }
    if detection_note:
        result["detection_note"] = detection_note
    return result
