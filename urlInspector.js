/**
 * Local-only URL structural analyzer and optional Safe Browsing v4 reputation lookup.
 * NEVER fetches or visits submitted URLs.
 */

const OFFICIAL_DOMAINS = new Set([
  'sbi.co.in',
  'onlinesbi.sbi',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'kotak.com',
  'rbi.org.in',
  'npci.org.in',
  'trai.gov.in',
  'cybercrime.gov.in',
  'incometax.gov.in',
  'uidai.gov.in',
  'indiapost.gov.in',
  'amazon.in',
  'amazon.com',
  'flipkart.com',
  'mahadiscom.in'
]);

const BRAND_KEYWORDS = /(sbi|hdfc|icici|axis|kotak|trai|rbi|npci|msedcl|bescom|amazon|flipkart|indiapost|fastag|uidai|yono|paytm|phonepe|gpay)/i;
const PHISH_KEYWORDS = /(kyc|verify|refund|billpay|sim-block|pan-update|admit|scholarship|claim|allot|support)/i;
const SHORTENER_HOSTS = /^(?:www\.)?(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|ngrok(?:-free)?\.app|ngrok\.io|shorturl\.at|is\.gd|t\.co)$/i;
const RISKY_TLDS = /\.(tk|ml|ga|cf|xyz|top|buzz|co|info|online|club|site|live|invalid)$/i;

export function isOfficialDomain(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host) return false;
  if (host.endsWith('.gov.in') || host.endsWith('.nic.in')) return true;
  for (const d of OFFICIAL_DOMAINS) {
    if (host === d || host.endsWith(`.${d}`)) return true;
  }
  return false;
}

export function inspectUrlsLocally(rawText) {
  const text = String(rawText || '');
  const candidates = new Set();

  for (const m of text.match(/https?:\/\/[^\s<>"']+/gi) || []) {
    candidates.add(m.replace(/[),.;!?]+$/, ''));
  }
  for (const m of text.match(/(?<![@\w.])(?:[a-zA-Z0-9-]+\.)+(?:com|in|co|org|net|gov|edu|io|info|biz|xyz|top|tk|ml|ga|cf|buzz|online|club|site|live|invalid|example)(?:\/[^\s<>"']*)?/gi) || []) {
    candidates.add(m.replace(/[),.;!?]+$/, ''));
  }

  const flagged = [];
  const allUrls = [];

  for (const raw of candidates) {
    allUrls.push(raw);
    const hasProto = /^https?:\/\//i.test(raw);
    let parsed;
    try {
      parsed = new URL(hasProto ? raw : `https://${raw}`);
    } catch {
      flagged.push({ url: raw, reasons: ['Malformed URL syntax'] });
      continue;
    }

    const host = (parsed.hostname || '').toLowerCase();
    const pathLower = (parsed.pathname || '').toLowerCase();
    const reasons = [];

    if (parsed.username || parsed.password) reasons.push('Embedded credentials (@) in URL');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) reasons.push('Raw IPv4 address host');
    if (host.startsWith('xn--') || host.includes('.xn--')) reasons.push('Punycode / IDN homograph domain');
    if (parsed.port && !['80', '443'].includes(parsed.port)) reasons.push(`Unusual port :${parsed.port}`);
    if (SHORTENER_HOSTS.test(host)) reasons.push('URL shortener or tunnel host');
    if (pathLower.endsWith('.apk')) reasons.push('Direct Android .apk download link');
    if (hasProto && parsed.protocol === 'http:') reasons.push('Unencrypted HTTP link');
    if (host.split('.').length >= 4 && !isOfficialDomain(host)) reasons.push('Excessive subdomain nesting');

    if (!isOfficialDomain(host)) {
      if (BRAND_KEYWORDS.test(host) && (RISKY_TLDS.test(host) || PHISH_KEYWORDS.test(host) || host.includes('-'))) {
        reasons.push('Lookalike brand or government keyword in non-official domain');
      } else if (PHISH_KEYWORDS.test(host) && !host.endsWith('.example')) {
        reasons.push('Suspicious verification/refund wording in domain name');
      } else if (PHISH_KEYWORDS.test(host) && (BRAND_KEYWORDS.test(host) || host.includes('-'))) {
        reasons.push('Phishing-style hyphenated verification domain');
      }
    }

    if (reasons.length > 0) {
      flagged.push({ url: raw, host, reasons });
    }
  }

  return { urls: allUrls, flagged };
}

export async function optionalSafeBrowsingCheck(urls = [], consentGranted = false) {
  const apiKey = process.env.SAFE_BROWSING_API_KEY;
  if (!consentGranted || !apiKey || !Array.isArray(urls) || urls.length === 0) {
    return { checked: false, matches: [], note: consentGranted ? 'Safe Browsing API key not configured' : 'External reputation lookup disabled by privacy settings' };
  }

  const normalized = urls
    .map((u) => (/^https?:\/\//i.test(u) ? u : `https://${u}`))
    .slice(0, 10);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const resp = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: 'kavach-shield', clientVersion: '2.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: normalized.map((url) => ({ url }))
          }
        })
      }
    );
    if (!resp.ok) return { checked: false, matches: [], note: `Safe Browsing returned HTTP ${resp.status}` };
    const data = await resp.json();
    const matches = Array.isArray(data?.matches) ? data.matches.map((m) => ({ url: m.threat?.url, threatType: m.threatType })) : [];
    return { checked: true, matches, note: matches.length ? 'Flagged by Google Safe Browsing' : 'No Safe Browsing match (not proof of safety)' };
  } catch {
    return { checked: false, matches: [], note: 'Safe Browsing lookup timed out or unreachable; local rules used' };
  } finally {
    clearTimeout(timer);
  }
}
