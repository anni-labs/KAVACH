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

const BRAND_KEYWORDS = /(sbi|hdfc|icici|axis|kotak|trai|rbi|npci|msedcl|bescom|amazon|flipkart|indiapost|fastag|uidai|yono|paytm|phonepe|gpay|googlepay)/i;
const TYPO_BRAND_LIST = ['hdfc', 'icici', 'axis', 'kotak', 'npci', 'trai', 'uidai', 'paytm', 'phonepe', 'googlepay', 'amazon', 'flipkart', 'msedcl', 'indiapost', 'bescom', 'fastag', 'yono'];
const PHISH_KEYWORDS = /(kyc|verify|refund|billpay|sim-block|pan-update|admit|scholarship|claim|allot|support|login|unlock)/i;
const SHORTENER_HOSTS = /^(?:www\.)?(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|ngrok(?:-free)?\.app|ngrok\.io|shorturl\.at|is\.gd|t\.co)$/i;
const RISKY_TLDS = /\.(tk|ml|ga|cf|xyz|top|buzz|co|info|online|club|site|live|invalid)$/i;

function normalizeLookalikeHost(host) {
  return String(host || '')
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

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
  const text = String(rawText || '').slice(0, 20000);
  const candidates = new Set();

  const maskedForBare = text.replace(/https?:\/\/[^\s<>"']{1,512}/gi, (m) => {
    if (candidates.size < 50) candidates.add(m.replace(/[),.;!?]+$/, ''));
    return ' '.repeat(m.length);
  });
  for (const m of maskedForBare.match(/(?<![@\w.])(?:[\p{L}0-9-]{1,63}\.){1,6}(?:com|in|co|org|net|gov|edu|io|info|biz|xyz|top|tk|ml|ga|cf|buzz|online|club|site|live|invalid|example|ly|gy|gd|at|app|me|gl|link|click)(?:\/[^\s<>"']{0,256})?/giu) || []) {
    if (candidates.size >= 50) break;
    candidates.add(m.replace(/[),.;!?]+$/, ''));
  }

  const flagged = [];
  const allUrls = [];

  for (const raw of candidates) {
    allUrls.push(raw);
    const hasProto = /^https?:\/\//i.test(raw);
    const rawAuthority = (raw.replace(/^https?:\/\//i, '').split(/[/?#]/)[0] || '').split('@').pop().split(':')[0];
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
    if (
      /^0x[0-9a-f]+(?:\.0x[0-9a-f]+)*$/i.test(rawAuthority) ||
      /^\d{8,10}$/.test(rawAuthority) ||
      /^0[0-7]+(?:\.[0-7]+){3}$/.test(rawAuthority)
    ) {
      reasons.push('Obfuscated decimal/hex/octal IP host');
    } else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
      reasons.push('Raw IPv4 address host');
    }
    if (/[^\x00-\x7f]/.test(rawAuthority) || host.startsWith('xn--') || host.includes('.xn--')) {
      reasons.push('Unicode homoglyph / Punycode IDN domain');
    }
    if (parsed.port && !['80', '443'].includes(parsed.port)) reasons.push(`Unusual port :${parsed.port}`);
    if (SHORTENER_HOSTS.test(host)) reasons.push('URL shortener or tunnel host');
    if (/\.(apk|exe|msi|bat|cmd|ps1|vbs|scr|hta|jar)$/i.test(pathLower)) {
      reasons.push('Direct executable or Android .apk download link');
    }
    if (hasProto && parsed.protocol === 'http:') reasons.push('Unencrypted HTTP link');
    if (host.split('.').length >= 4 && !isOfficialDomain(host)) reasons.push('Excessive subdomain nesting');

    if (!isOfficialDomain(host)) {
      const hostStem = host.split('.').slice(0, -1).join('.');
      const normalizedStem = normalizeLookalikeHost(hostStem);
      const typoMatched =
        normalizedStem !== hostStem &&
        (TYPO_BRAND_LIST.some((b) => normalizedStem.includes(b)) || /\bsbi\b/i.test(normalizedStem.replace(/-/g, ' ')));

      if (typoMatched) {
        reasons.push('Typosquatted or leetspeak brand impersonation domain');
      } else if (BRAND_KEYWORDS.test(host) && (RISKY_TLDS.test(host) || PHISH_KEYWORDS.test(host) || host.includes('-'))) {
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

export async function optionalSafeBrowsingCheck(urls = [], consentGranted = false, { signal = null } = {}) {
  const apiKey = process.env.SAFE_BROWSING_API_KEY;
  if (!consentGranted || !apiKey || !Array.isArray(urls) || urls.length === 0) {
    return { checked: false, matches: [], note: consentGranted ? 'Safe Browsing API key not configured' : 'External reputation lookup disabled by privacy settings' };
  }
  if (signal?.aborted) {
    return { checked: false, matches: [], note: 'Safe Browsing check aborted' };
  }

  const normalized = urls
    .map((u) => (/^https?:\/\//i.test(u) ? u : `https://${u}`))
    .slice(0, 10);

  const controller = new AbortController();
  const onParentAbort = () => controller.abort();
  signal?.addEventListener('abort', onParentAbort, { once: true });
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const resp = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: 'kavach-shield', clientVersion: '4.0.0' },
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
    signal?.removeEventListener('abort', onParentAbort);
  }
}
