'use strict';

const BACKEND_URL = location.hostname === 'localhost'
  ? 'http://localhost:8000'
  : 'https://shieldcheck-shzo.onrender.com';
const SLOW_AFTER_MS = 6000;
const GIVE_UP_AFTER_MS = 90000;

const $ = (id) => document.getElementById(id);

const VERDICTS = {
  safe: ['Looks safe', 'Still check that the owner below is who you expect.'],
  suspicious: ['Check before you open', 'Contact the sender using a number or website you already know.'],
  dangerous: ['Do not open it', 'Do not reply, pay or enter any details. Delete the message.'],
};

const THREATS = {
  MALWARE: 'harmful software',
  SOCIAL_ENGINEERING: 'phishing',
  UNWANTED_SOFTWARE: 'unwanted software',
  POTENTIALLY_HARMFUL_APPLICATION: 'a harmful app',
};

// Feature name: [plain-English reason, whether the measured value supports saying it].
const LINK_REASONS = {
  url_length: ['a long address', (v) => v > 60],
  num_dots: ['many dots', (v) => v > 3],
  num_hyphens: ['hyphens', (v) => v > 0],
  num_at: ['an @ sign that hides the real address', (v) => v > 0],
  has_ip_address: ['a bare number instead of a name', (v) => v === 1],
  https_present: ['no secure connection (https)', (v) => v === 0],
  subdomain_count: ['extra names in front of the real owner', (v) => v > 1],
  tld_suspicious: ['an ending often used in scams', (v) => v === 1],
  levenshtein_min: ['a name one or two letters away from a known brand', (v) => v === 1 || v === 2],
};

const MESSAGE_SIGNS = {
  urgent_language: 'pressure to act fast',
  sender_spoofing: 'a sender name that does not match the address',
  credential_request: 'a request for a password, OTP or card number',
  payment_urgency: 'a threat about a payment or fine',
  suspicious_link: 'a link that does not match the sender',
  generic_greeting: 'a generic greeting',
  prize_scam: 'a prize or gift offer',
  impersonation: 'someone posing as a known organisation',
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function shorten(text, max) {
  return text.length > max ? text.slice(0, max - 1) + '…' : text;
}

// Without an owner the whole address stays grey, which is the "still checking" state.
function showAnatomy(rawUrl, owner) {
  const url = new URL(rawUrl);
  const ownerHost = owner ? new URL(`http://${owner}`).hostname : '';
  const host = url.hostname;
  const front = ownerHost && host.endsWith(ownerHost) ? host.slice(0, -ownerHost.length) : host;
  const rest = shorten((url.port && `:${url.port}`) + (url.pathname + url.search).replace(/^\/$/, ''), 28);

  const parts = [];
  const add = (className, text, caption) => {
    if (!text) return;
    const part = el('span', className);
    part.append(el('span', 'text', text));
    if (caption) part.append(el('small', '', caption));
    parts.push(part);
  };
  add('part', front, ownerHost && front !== 'www.' ? 'Anyone can type this' : '');
  if (ownerHost) {
    add('part owner', ownerHost, ownerHost.includes('xn--')
      ? 'The real owner. The name hides foreign letters.'
      : 'The real owner');
  }
  add('part', rest);

  const anatomy = $('anatomy');
  anatomy.classList.remove('marked');
  anatomy.style.setProperty('--chars', Math.max(12, (host + rest).length));
  anatomy.style.setProperty('--longest', Math.max(12, front.length, ownerHost.length, rest.length));
  anatomy.replaceChildren(...parts);
  if (ownerHost) {
    void anatomy.offsetWidth; // start the marker stroke from zero
    anatomy.classList.add('marked');
  }
}

function describeEvidence({ signals }) {
  const { virustotal: vt, safe_browsing: sb, heuristics: shape, llm } = signals;
  const rows = [];

  if (!vt.vt_total) rows.push(['VirusTotal', 'No answer for this link yet.']);
  else if (vt.vt_malicious) rows.push(['VirusTotal', `${vt.vt_malicious} of ${vt.vt_total} security engines report this link.`, true]);
  else rows.push(['VirusTotal', `None of ${vt.vt_total} security engines report this link.`]);

  if (sb.sb_error) rows.push(['Google Safe Browsing', 'Could not be reached.']);
  else if (sb.sb_flagged) rows.push(['Google Safe Browsing', `Listed for ${THREATS[sb.sb_threat_type] || 'being dangerous'}.`, true]);
  else rows.push(['Google Safe Browsing', "Not on Google's list of dangerous sites."]);

  if (shape.score > 0.5) {
    const reasons = shape.top_signals
      .filter((signal) => signal.includes('raises risk'))
      .map((signal) => signal.split(' ')[0])
      .filter((name) => LINK_REASONS[name]?.[1](shape.features[name]))
      .map((name) => LINK_REASONS[name][0]);
    rows.push(['Shape of the link', 'Resembles links used in phishing'
      + (reasons.length ? `: ${reasons.join(', ')}.` : ', though ordinary links can too.')]);
  } else {
    rows.push(['Shape of the link', 'Nothing unusual.']);
  }

  if (!llm) {
    rows.push(['Wording of the message', 'Not checked. Paste the message for a fuller answer.']);
  } else if (llm.llm_error) {
    rows.push(['Wording of the message', 'Could not be read this time. Try again in a minute.']);
  } else {
    const signs = llm.llm_signals.map((sign) => MESSAGE_SIGNS[sign]).filter(Boolean);
    rows.push(['Wording of the message', llm.llm_summary
      + (signs.length ? ` Found: ${signs.join(', ')}.` : ''), llm.llm_score > 0.6]);
  }
  return rows;
}

function showResult(data) {
  const [title, advice] = VERDICTS[data.verdict];
  $('verdict').dataset.verdict = data.verdict;
  $('verdictTitle').textContent = title;
  // Rounded down so a score just under a threshold matches its verdict.
  $('verdictScore').textContent = `Risk ${Math.floor(data.score)} of 100`;
  $('verdictAdvice').textContent = advice;
  $('verdictNote').textContent = data.detection_note || '';
  $('evidence').replaceChildren(...describeEvidence(data).map(([name, finding, bad]) => {
    const row = el('div', bad ? 'bad' : '');
    row.append(el('dt', '', name), el('dd', '', finding));
    return row;
  }));
  $('sheetIntro').textContent = 'The highlighted part is who owns this link.';
  $('verdict').hidden = false;
  $('evidence').hidden = false;
  showAnatomy(data.url, data.owner);
  $('verdictTitle').focus({ preventScroll: true });
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  $('panel').scrollIntoView({ block: 'start', behavior: calm ? 'auto' : 'smooth' });
}

function showError(message) {
  $('formError').textContent = message;
}

function rejectUrl(message) {
  showError(message);
  $('urlInput').setAttribute('aria-invalid', 'true');
  $('urlInput').focus();
}

function parseUrl(text) {
  try {
    const url = new URL(text.includes('://') ? text : `http://${text}`);
    return /^https?:$/.test(url.protocol) && /[.:]/.test(url.hostname) ? url.href : null;
  } catch {
    return null;
  }
}

async function requestScan(url, message) {
  const response = await fetch(`${BACKEND_URL}/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, email_text: message || null }),
    signal: AbortSignal.timeout(GIVE_UP_AFTER_MS),
  });
  const data = await response.json().catch(() => null);
  if (response.ok && data) return data;
  const error = new Error(typeof data?.detail === 'string' ? data.detail : 'The scan failed. Try again.');
  error.badUrl = response.status === 422;
  throw error;
}

let scanning = false;

$('scanForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (scanning) return;
  showError('');
  $('urlInput').removeAttribute('aria-invalid');

  const typed = $('urlInput').value.trim();
  if (!typed) return rejectUrl('Paste the link you want to check.');
  const url = /\s/.test(typed) ? null : parseUrl(typed);
  if (!url) return rejectUrl('That is not a web address. It should look like example.com or https://example.com.');

  scanning = true;
  $('scanBtn').setAttribute('aria-disabled', 'true');
  $('scanBtn').textContent = 'Checking';
  $('verdict').hidden = true;
  $('evidence').hidden = true;
  $('sheetIntro').textContent = 'The link you pasted';
  $('status').textContent = 'Checking this link.';
  showAnatomy(url);
  const slow = setTimeout(() => {
    $('status').textContent = 'Still checking. The first check of the day can take a minute.';
  }, SLOW_AFTER_MS);

  try {
    // The typed text is sent, not the browser's tidied-up version, so oddities stay visible to the scanner.
    showResult(await requestScan(typed, $('emailInput').value.trim()));
  } catch (error) {
    $('sheetIntro').textContent = 'This link was not checked. Do not open it yet.';
    if (error.badUrl) rejectUrl('That link could not be read. Copy it again and paste the whole address.');
    else if (error.name === 'TimeoutError') showError('The scanner took too long to answer. Try again.');
    else if (error instanceof TypeError) showError('Could not reach the scanner. Check your internet and try again.');
    else showError(error.message);
  } finally {
    clearTimeout(slow);
    $('status').textContent = '';
    scanning = false;
    $('scanBtn').removeAttribute('aria-disabled');
    $('scanBtn').textContent = 'Check this link';
  }
});
