/* api/exposure.js
   Server-side proxy for Hudson Rock (Cavalier) free OSINT endpoints.
   - Browser only talks to /api/exposure (CSP connect-src 'self' stays valid)
   - Strict input validation + endpoint allowlist (no open proxy / no SSRF)
   - Best-effort rate limit, timeout and short cache
   Docs: https://docs.hudsonrock.com/
*/
const BASE = 'https://cavalier.hudsonrock.com/api/json/v2/osint-tools';

const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const EMAIL_RE = /^(?=.{6,254}$)[^\s@<>"']{1,64}@([a-z0-9-]+\.)+[a-z]{2,63}$/i;

const ENDPOINTS = {
  domain: { path: 'search-by-domain', param: 'domain', re: DOMAIN_RE },
  urls:   { path: 'urls-by-domain',   param: 'domain', re: DOMAIN_RE },
  email:  { path: 'search-by-email',  param: 'email',  re: EMAIL_RE }
};

/* best-effort per-instance limiter (serverless instances are ephemeral) */
const HITS = new Map();
const WINDOW_MS = 60000, MAX_HITS = 20;
function limited(ip) {
  const now = Date.now();
  const arr = (HITS.get(ip) || []).filter(t => now - t < WINDOW_MS);
  arr.push(now);
  HITS.set(ip, arr);
  if (HITS.size > 5000) HITS.clear();
  return arr.length > MAX_HITS;
}

module.exports = async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (req.method !== 'GET') {
    res.statusCode = 405;
    return res.end(JSON.stringify({ error: 'Method not allowed' }));
  }

  const ip = String(req.headers['x-vercel-forwarded-for'] || req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'x').split(',')[0].trim();
  if (limited(ip)) {
    res.statusCode = 429;
    return res.end(JSON.stringify({ error: 'Too many requests. Please wait a minute and try again.' }));
  }

  const url = new URL(req.url, 'http://localhost');
  const type = (url.searchParams.get('type') || '').toLowerCase();
  const q = (url.searchParams.get('q') || '').trim();
  const ep = ENDPOINTS[type];

  if (!ep) {
    res.statusCode = 400;
    return res.end(JSON.stringify({ error: 'Invalid type. Use domain, urls or email.' }));
  }
  if (!ep.re.test(q)) {
    res.statusCode = 400;
    return res.end(JSON.stringify({ error: type === 'email' ? 'Please enter a valid email address.' : 'Please enter a valid domain, e.g. example.com' }));
  }

  const target = `${BASE}/${ep.path}?${ep.param}=${encodeURIComponent(q)}`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);

  try {
    const r = await fetch(target, { headers: { Accept: 'application/json', 'User-Agent': 'rochacrypt-exposure/1.0' }, signal: ctrl.signal });
    const text = await r.text();
    let data;
    try { data = JSON.parse(text); } catch (_) { data = null; }

    if (!r.ok || data === null) {
      res.statusCode = r.status === 429 ? 429 : 502;
      return res.end(JSON.stringify({ error: r.status === 429 ? 'Upstream rate limit reached. Try again shortly.' : 'Hudson Rock did not return a valid response.', upstreamStatus: r.status }));
    }
    res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=600');
    res.statusCode = 200;
    return res.end(JSON.stringify({ type, query: q, fetchedAt: new Date().toISOString(), result: data }));
  } catch (e) {
    res.statusCode = e.name === 'AbortError' ? 504 : 502;
    return res.end(JSON.stringify({ error: e.name === 'AbortError' ? 'Hudson Rock timed out.' : 'Could not reach Hudson Rock.' }));
  } finally {
    clearTimeout(timer);
  }
};
