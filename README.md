# ShieldCheck

**Phishing and scam detection for small businesses in India.**

Paste a suspicious URL or email and get a plain-English verdict, with the real owner of the link highlighted. No technical knowledge required.

🔗 **[Live Demo](https://shieldcheck-lime.vercel.app)**

## The Problem

Small businesses in India are the #1 target for phishing attacks: fake GST notices, HDFC/SBI impersonation, UPI fraud, bogus vendor invoices. They have no IT team to ask. They either click (bad) or ignore legitimate emails (also bad). ShieldCheck gives them a 30-second answer.

## How It Works

ShieldCheck runs every URL and email through four independent detection layers, then combines them into a single calibrated risk score (0–100):

| Layer | What it does | Weight |
|---|---|---|
| **URL Heuristics** | LightGBM classifier trained on PhishTank. 14 URL-level features, including domain entropy, typosquatting distance, HTTPS presence and subdomain count. | 30–45% |
| **VirusTotal** | Checks against 90+ antivirus engines via the VT API. | 25–40% |
| **Cloudflare DNS** | Asks Cloudflare's security resolver whether it blocks the host as malware or phishing. No key needed. | 10–15% |
| **LLM Analysis** | Gemini analyzes email text for urgency language, sender spoofing, credential harvesting, and impersonation signals. | 10–35% (when email provided) |

Verdicts are returned as:

| Score | Verdict |
|---|---|
| 0–39 | ✅ Looks Safe |
| 40–74 | ⚠️ Suspicious: Proceed with Caution |
| 75–100 | 🚨 Dangerous: Do Not Click |

## Architecture

```
frontend/                    # Static site, no build step
  index.html, styles.css, app.js, theme.js (dark mode)
  vercel.json                # Security headers (strict CSP)
backend/
  main.py                    # FastAPI app: validation, limits, /scan, CSV scan logger
  scanner.py                 # Score aggregation + calibration logic
  heuristics.py              # LightGBM features, inference, link owner
  threat_intel.py            # VirusTotal + Cloudflare DNS clients
  llm_analysis.py            # Gemini API client
model/lgbm_phish.pkl         # Trained LightGBM model
tests/
  test_security.py           # Offline: limits, secrets, verdict rules
  test_scan.py               # Pipeline tests (one calls the live APIs)
  test_llm.py                # Calls the live Gemini API
DESIGN.md                    # Colours, type and interface rules
```

**Stack:** FastAPI · LightGBM · Google Gemini · VirusTotal API · Cloudflare DNS · Vanilla JS · Deployed on Render + Vercel

## Detection Pipeline: Design Decisions

These are the non-obvious decisions made during development and the reasoning behind each.

### 1. Why four layers instead of just VirusTotal?

VirusTotal and Cloudflare have no data on fresh phishing campaigns. A brand-new domain registered this morning returns zero hits on both. This is the most dangerous case for small businesses, who are frequently targeted by campaigns that haven't hit threat intel feeds yet. The LightGBM heuristics layer and Gemini LLM layer operate entirely on the URL and email content itself, with no dependency on reputation databases. They catch what threat intel misses.

### Why Cloudflare instead of the Google Safe Browsing API?

The Google API needs a Google Cloud project and is limited to non-commercial use. Cloudflare's resolver needs no account. In a check on 22 December 2026 it blocked 49 of 60 sites sampled from the OpenPhish feed and none of 18 well-known legitimate sites. Google's own verdict is still used, because VirusTotal includes it in its report.

### 2. Calibration floor rules

Explicit floor rules override the weighted score:

**Confirmed reports:** a Cloudflare block, a Google Safe Browsing verdict inside the VirusTotal report, or 3 or more VirusTotal engines, is always dangerous (75+). One or two engines is at least suspicious (40+). Without this, 5 engines out of 90 would average out to "safe".

**Unfinished checks:** a check that did not answer is not a clean result. The score is floored at 40 when the message could not be read, when both reputation services are down, or when VirusTotal has no answer and the link itself looks bad. The response lists these checks in `unavailable`.

**Floor 1: Heuristics + LLM agreement:**
If `heuristics_score > 0.85` AND `llm_score > 0.70`, the score is floored at 70 regardless of threat intel data. Both independent local layers agree this is high risk. A `detection_note` is added to the response: *"Flagged by local ML and LLM analysis. Threat intel has no data yet (possibly a new campaign)."*

**Floor 2: Strong LLM signal on email:**
If email text is provided AND `llm_score > 0.85`, the score is floored at 40 regardless of URL reputation. When a user hands you an email for analysis and the LLM is highly confident it is phishing, a clean URL reputation is not sufficient to call it safe.

**The tradeoff:** These floors deliberately bias toward false positives over false negatives. For small businesses, a missed phishing attack is far more costly than a false alarm on a legitimate email.

### 3. Email-aware weight rebalancing

When email text is provided and `llm_score > 0.60`, the layer weights shift:

| Mode | Heuristics | VirusTotal | Cloudflare | LLM |
|---|---|---|---|---|
| URL only | 40% | 45% | 15% | n/a |
| URL + email (LLM < 0.60) | 35% | 40% | 15% | 10% |
| URL + email (LLM > 0.60) | 30% | 25% | 10% | 35% |

When the LLM finds strong phishing signals in the email content, it earns more weight. Threat intel APIs are demoted because they are less informative than explicit semantic evidence in the email itself.

### 4. Why LightGBM for URL heuristics?

LightGBM trains fast, handles tabular features well, and is interpretable via SHAP. The top 5 features driving each prediction are returned in the API response as `top_signals`. This lets users and developers understand why a URL was flagged, not just that it was flagged. Explainability is a first-class requirement for any security tool used by non-technical users.

### 5. Why Gemini over other LLMs?

Gemini Flash Lite has a higher free-tier rate limit than alternatives, which matters at the current scale. The model is prompted to return structured JSON directly via `response_mime_type="application/json"`, which eliminates markdown fence parsing issues. The prompt includes a retry-once mechanism: on JSON parse failure, it retries with an explicit "return raw JSON only" note. On second failure it returns a safe fallback; a logging failure should never crash the endpoint.

### 6. CSV scan logger

Every successful `/scan` call appends a row to `scan_log.csv` with timestamp, URL (without credentials, query string or fragment), score, verdict, and all signal values. Message text is never stored. A logging failure is reported in the server log and never surfaces to the user. This generates the operational data needed to track real usage, tune weights over time, and validate model performance in production.

### 7. Known limitation: the URL model

The legitimate training examples are built from 500 well-known domains and a handful of path templates, so the model scores many ordinary links with paths as phishing. That is why it can never mark a link dangerous alone. Retraining on real legitimate URLs is the most useful next improvement.

## Security

- Input is validated and capped: `http`/`https` links only, 2,048 characters per link, 20,000 per message.
- Rate limits: 10 scans a minute per client and 60 overall, held in memory for a single instance.
- CORS is limited to the live site and `localhost:5173`. Set `ALLOWED_ORIGINS` to change it.
- API keys travel in headers and errors returned to the browser are generic.
- Message text is passed to Gemini as untrusted data, and its answer is validated before use.
- The site ships a strict Content Security Policy with no inline or third-party code.

## API

```
POST /scan
Content-Type: application/json

{
  "url": "https://example.com",
  "email_text": "Dear customer, your account is suspended..."
}
```

Response:

```json
{
  "url": "https://example.com",
  "owner": "example.com",
  "score": 70.0,
  "verdict": "suspicious",
  "verdict_message": "Proceed with caution. Verify before clicking.",
  "unavailable": [],
  "detection_note": "Flagged by local ML and LLM analysis. Threat intel has no data yet (possibly a new campaign).",
  "signals": {
    "heuristics": {
      "score": 0.91,
      "features": { "https_present": 0, "num_hyphens": 2 },
      "top_signals": ["https_present (raises risk, value=0)", "num_hyphens (raises risk, value=2)"]
    },
    "virustotal": { "vt_malicious": 0, "vt_total": 90, "vt_cached": false, "vt_google_flagged": false },
    "cloudflare": { "cf_blocked": false },
    "llm": {
      "llm_score": 0.95,
      "llm_signals": ["urgent_language", "credential_request", "impersonation"],
      "llm_summary": "This email is impersonating HDFC Bank to steal your OTP."
    }
  }
}
```

## Running Locally

**Prerequisites:** Python 3.12+, API keys for VirusTotal and Google AI (Gemini).

```bash
git clone https://github.com/Simarbir2112006/shieldcheck.git
cd shieldcheck

cp .env.example .env            # then add your API keys
pip install -r requirements-dev.txt

# Backend
cd backend
uvicorn main:app --reload --port 8000

# Frontend (separate terminal, from the project root)
python3 -m http.server 5173 -d frontend
```

Open http://localhost:5173. On `localhost` the page talks to port 8000 automatically.

## Tests

```bash
pytest tests/test_security.py   # offline
pytest tests                    # also calls the live APIs, needs keys
```

## Environment Variables

See `.env.example` for required keys:

| Variable | Where to get it |
|---|---|
| `VIRUSTOTAL_API_KEY` | [virustotal.com](https://www.virustotal.com) (free tier, 500 req/day) |
| `GOOGLE_AI_STUDIO_KEY` | [aistudio.google.com](https://aistudio.google.com) (free tier) |

## Deployment

- **Backend:** Render (free tier): spins down after 15 min inactivity; first request after cold start takes ~30s
- **Frontend:** Vercel (free tier): always on, globally distributed. Deploy the backend first, because the page needs its `owner` field

## License

MIT © 2026 Simarbir Singh Sandhu